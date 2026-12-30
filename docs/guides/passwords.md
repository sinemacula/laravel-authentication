# Passwords

`Auth::passwords($guard)` is the password service of a `jwt` guard (an `InvalidArgumentException` names any other):
the password policy, changing or establishing a signed-in identity's password, resets, and the trusted call that sets a
password. Routes, forms and messages stay yours.

## Password policy

```php
'passwords' => [
    'min_length' => 15,
    'max_length' => 128,
    'letters'    => false,
    'mixed_case' => false,
    'numbers'    => false,
    'symbols'    => false,
    'breached'   => ['when_unavailable' => 'reject'],
    'reset'      => ['link_ttl_seconds' => 3600],
],
```

A new password has at least `min_length` characters (8 to 128) and at most `max_length` (`min_length` to 4096), counted
as Laravel's `min` and `max` rules count them (`mb_strlen`). The default minimum of 15 is NIST SP 800-63B's for a
password used as the only factor; if every sign-in also requires a further factor (see
[Additional factors](signing-in.md#additional-factors)), you may lower it to 8. While Laravel's hashing driver is bcrypt
(its default), which reads only the first 72 bytes and ignores the rest, a password of more than 72 bytes is refused as
too long, and `min_length` may be at most 72; bcrypt also cannot hash a null character, so a password holding one is
refused as `null_character` rather than failing in the hasher. `letters`, `mixed_case`, `numbers` and `symbols` turn on
the composition rules of Laravel's `Password` rule, with its exact expressions; they are off by default, as NIST advises
against them. Each value fails closed with an `InvalidArgumentException` naming the key when a password is first
checked, and `authentication:check` reports it under `[passwords]`.

A password that passes those rules is then given to the bound `BreachedPasswordChecker`, which says whether it is known
from a breach. The package ships no breach service: the default checker, `NoBreachedPasswordCheck`, finds nothing, so
it protects nothing, and NIST expects a check against a blocklist of breached and common passwords. Bind your own:

```php
use App\Auth\BreachRangeChecker;
use SineMacula\Laravel\Authentication\Contracts\BreachedPasswordChecker;

$this->app->singleton(BreachedPasswordChecker::class, BreachRangeChecker::class);
```

```php
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use SineMacula\Laravel\Authentication\Contracts\BreachedPasswordChecker;
use SineMacula\Laravel\Authentication\Exceptions\BreachedPasswordCheckUnavailableException;

// Asks a breach corpus that answers by hash prefix, so the password never leaves the server.
final class BreachRangeChecker implements BreachedPasswordChecker
{
    public function isBreached(#[\SensitiveParameter] string $password): bool
    {
        $hash = strtoupper(sha1($password));

        try {
            $response = Http::timeout(2)->get(config('services.breaches.url') . '/range/' . substr($hash, 0, 5))->throw();
        } catch (ConnectionException|RequestException) {
            throw new BreachedPasswordCheckUnavailableException('The breached-password service did not answer.');
        }

        return str_contains($response->body(), substr($hash, 5) . ':');
    }
}
```

When the checker cannot answer, it throws `BreachedPasswordCheckUnavailableException` (never with the password in the
message): the exception is reported to your exception handler, and `breached.when_unavailable` decides what happens to
the password. Laravel's own breached check, `Password::uncompromised()` over its `UncompromisedVerifier`, is not the
seam: its verifier reports an outage and answers "not breached", so it always fails open and `when_unavailable` could
not hold. `reject` (the default) refuses it as `breach_check_unavailable`, failing closed, so an outage blocks new
passwords rather than letting a breached one through; `allow` lets it through, failing open. Any other exception the
checker throws propagates.

`check($password)` gives the policy's verdict, a `PasswordCheck` whose `violations` list every rule the password breaks
(`passes()` when there is none), as `PasswordViolation` cases: `too_short`, `too_long`, `null_character`, `letters`,
`mixed_case`, `numbers`, `symbols`, and, only once the others pass, `breached` or `breach_check_unavailable`. `rule()`
returns Laravel's `Password` rule with the same length and composition, for a form request's validation:

```php
use SineMacula\Laravel\Authentication\Facades\Auth;

$request->validate(['password' => ['required', 'confirmed', Auth::passwords('api')->rule()]]);
```

The rule runs no breached check (it does not add `uncompromised()`) and cannot see bcrypt's byte limit or its null
character, so `set()` (or `check()`) has the last word. It is built from the package's settings, not from
`Password::defaults()`: a form that validates with your own defaults is checked against those, and `set()` still applies
the package's policy. The policy applies only to passwords being set: the automatic rehash of an outdated hash on
sign-in re-encodes the password the identity already has, so an older password shorter than today's minimum still signs
in, and is rehashed.

## Changing or establishing a password

`change($session, $current, $password, $client)` changes the password of the identity signed in with `$session`, given
its current one; `establish($session, $password, $client)` gives an identity that has no password (one that signs in by
code, a passkey or an external provider) its first, on the strength of a recent authentication. Both keep `$session`
signed in and end every other session of the identity, through every guard, pending ones included, moving its cutoff,
and answer a `PasswordResult`:

```php
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Http\ClientContext;

Route::middleware('auth:api')->put('/password', function (Request $request) {
    $request->validate(['current_password' => 'required', 'password' => ['required', 'confirmed', Auth::passwords('api')->rule()]]);

    $result = Auth::passwords('api')->change(Auth::session(), $request->input('current_password'), $request->input('password'), ClientContext::fromRequest($request));

    return match (true) {
        $result->isSet()                                       => response()->noContent(),
        $result->reason === FailureReason::RATE_LIMITED        => response()->json(['message' => 'Too many attempts.'], 429)->header('Retry-After', (string) $result->retryAfter),
        $result->reason === FailureReason::INVALID_CREDENTIALS => response()->json(['message' => 'The current password is wrong.'], 422),
        $result->reason === FailureReason::PASSWORD_NOT_SET    => response()->json(['message' => 'You have no password yet: set one instead.'], 409),
        $result->reason !== null                               => response()->json(['message' => 'Sign in again.'], 401),
        default                                                => response()->json(['violations' => array_map(fn ($v) => $v->value, $result->violations)], 422),
    };
});

Route::middleware('auth:api')->post('/password', function (Request $request) {
    $result = Auth::passwords('api')->establish(Auth::session(), $request->input('password'), ClientContext::fromRequest($request));

    return match (true) {
        $result->isSet()                                             => response()->noContent(),
        $result->reason === FailureReason::REAUTHENTICATION_REQUIRED => response()->json(['message' => 'Confirm it is you first.'], 403),
        $result->reason === FailureReason::PASSWORD_ALREADY_SET      => response()->json(['message' => 'You already have a password.'], 409),
        $result->reason !== null                                     => response()->json(['message' => 'Sign in again.'], 401),
        default                                                      => response()->json(['violations' => array_map(fn ($v) => $v->value, $result->violations)], 422),
    };
});
```

The session is read again on the write connection: it must still be that session (a reissued key is not), of this
guard, not revoked, not pending, not ended, and a person's (`session_unknown`, `session_guard_mismatch`,
`session_revoked`, `session_pending`, `session_expired`, `machine_identity`); its owner, reloaded through the guard's
provider, must be found (`identity_unknown`) and must live on the storage connection (a `LogicException` otherwise,
before anything is counted), so the password, the revocations and the cutoff commit as one.

A change needs the identity to have a password (`password_not_set` otherwise: establish one). The current password is
checked inside the guard's credential timebox and counted first against the account and the IP address under the guard's
`sign_in` limits, before any transaction, as a sign-in's password is (`rate_limited`, with `retryAfter`); a wrong one is
`invalid_credentials`, and a right one gives its slot back. The policy then judges the new password (the `violations`,
with no `reason`). Then, in one transaction, the identity's row is locked, then the session's: the session must still be
as above, and the hash must still be the one the current password was checked against (`invalid_credentials` when a
reset or another change wrote one meanwhile). The password is written as a change through `set()` would write it, every
other session ends (`password_changed`), and `PasswordSet` follows once it commits.

An establishment needs the identity to have no password (`password_already_set`, checked first and again under the
identity's lock) and a proof on the session fresh enough for the `password_establishment` operation
(`reauthentication_required` otherwise; configure it under `freshness`, see [Freshness](sessions.md#freshness)): by
default, any proof made within the last 900 seconds, so a session signed in moments ago establishes one, and an older
one reauthenticates first. The freshness is judged under the identity's and the session's locks, the freshness policy
asked current, on the session's proofs as committed (see [Issuance order](sessions.md#issuance-order)): a proof voided
before the establishment never counts, and one recorded before it does, whatever a transaction of yours around the call
read first. The password is written only while the row still has none, in the same statement, so of two establishments,
or an establishment and a reset, at most one writes; every other session ends (`password_established`), with the proofs
and pending identifier changes a change ends (see [Setting a password](#setting-a-password)), and `PasswordSet` reports
the flow `establishment`. Every refusal but a rejected password is reported by `AuthenticationFailed` on the
`password_change` flow.

On MySQL and MariaDB at REPEATABLE READ the judgement's read of the proofs holds the gaps beside the session's proofs
until the establishment's transaction ends (yours, when you wrap the call), and the establishment then ends the
identity's other sessions. A request on a neighbouring session of the same identity that holds that session's row while
it records a proof falling in one of those gaps (a step-up, a reauthentication) waits on the establishment while the
establishment waits on its row, and the database fails one of them as a deadlock: nothing is half-written, and inside a
transaction of yours it reaches you as Laravel's `DeadlockException` with your level restored. Roll your whole
transaction back and retry it.

## Setting a password

`set($identity, $password, $flow, $client, ?Session $except = null)` applies the policy, and only a password that passes
is hashed with Laravel's `Hasher` and stored; a password that fails writes nothing and reports nothing. The result is a
`PasswordResult`: `set` (or `isSet()`), the `violations` when it was not, and how many sessions the flow `revoked`. The
events report `$client`: the request's `ClientContext`, or, from a queued job or a console command, one built for the
client it acts for. The `PasswordFlow` decides what else happens, in one transaction on the identity's connection:

| Flow           | For                                                       | Ends                                                |
|----------------|-----------------------------------------------------------|-----------------------------------------------------|
| `REGISTRATION` | The first password of an identity your registration makes | No session                                          |
| `CHANGE`       | A signed-in identity replacing its own password           | Every session but `$except`, as `passwordChanged()` |
| `RESET`        | A password set without the old one, after a proof         | Every session, as `passwordReset()`                 |

```php
use SineMacula\Laravel\Authentication\Contracts\AttemptLimiter;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Passwords\Enums\PasswordFlow;
use SineMacula\Laravel\Authentication\RateLimiting\AttemptSubject;
use SineMacula\Laravel\Authentication\RateLimiting\Enums\AttemptFlow;

Route::middleware('auth:api')->put('/password', function (Request $request, AttemptLimiter $limiter) {
    $passwords = Auth::passwords('api');
    $identity  = Auth::identity();

    $request->validate(['current_password' => 'required', 'password' => ['required', 'confirmed', $passwords->rule()]]);

    $slot = $limiter->acquire(new AttemptSubject('api', AttemptFlow::SIGN_IN, $identity->email, 'email', $request->ip()));

    if (!$slot->granted()) {
        return response()->json(['message' => 'Too many attempts.'], 429)->header('Retry-After', (string) $slot->retryAfter);
    }

    $result = $identity->getConnection()->transaction(function () use ($passwords, $identity, $request) {
        $locked = $identity->newQuery()->lockForUpdate()->find($identity->getKey());
        $right  = $locked !== null && Auth::guard('api')->getProvider()->validateCredentials($locked, ['password' => $request->input('current_password')]);

        return $right ? $passwords->set($locked, $request->input('password'), PasswordFlow::CHANGE, ClientContext::fromRequest($request), Auth::session()) : null;
    });

    if ($result === null) {
        return response()->json(['message' => 'The current password is wrong.'], 422);
    }

    $limiter->release($slot);

    return $result->isSet()
        ? response()->noContent()
        : response()->json(['violations' => array_map(fn ($violation) => $violation->value, $result->violations)], 422);
});
```

`set()` is a trusted call, as `login()` is: you decide that the identity may have the password, and you choose the flow
on the server, never from input, because a registration ends no session. Prefer `change()`, which does all of the
following for you; with `set()`, ask for a recent reauthentication before a change, as above, so a stolen session cannot
change the password and keep itself signed in. An establishment is `establish()`'s alone (`set()` refuses the flow with
an `InvalidArgumentException`). Checking the current password with the provider's `validateCredentials()` counts no
attempt, so the route takes a slot of the guard's `sign_in` limits from the bound `AttemptLimiter` first, as a sign-in's
password does, counted in the database for the identifier and the IP address, and gives it back once the password is
right. The transaction locks the identity's row before the current password is checked and holds it through `set()`, so
a reset racing the change comes either before the check, which then fails against the reset's password, or after the
change, whose new password outdates the reset's link or code. Without the lock, a request that checked the old password
before a reset could set its own after it. The current password is checked against the row the transaction locked, not
against an identity looked up by its address: by then another identity may hold the address the session was opened with.
Take and give back the slot outside the transaction: inside it, the counters' rows would stay locked until the commit,
and on MySQL two transactions that each create a counter in the same gap of the index deadlock. A change ends every
session of the identity, through every guard, but the session in `$except` (the request's own session, to keep it signed
in; `null` ends them all); a reset ends every session. Both move the identity's "tokens valid after" cutoff when it
keeps one, its pending sessions ended with the rest (see [Revoking on security
changes](sessions.md#revoking-on-security-changes)), and report each revoked session with `SessionRevoked` and then
`SignedOutEverywhere`. `$except` is for a change only. Whatever the flow, the same transaction invalidates every
password reset link and code still waiting for the identity's identifiers, through every guard whose provider returns
the identity (a provider whose configuration names no model, a custom `Auth::provider()` driver, is assumed to; see
[Password reset](#password-reset)): a link or code someone else obtained before cannot take the account back once its
owner has set a new password. A change or a reset also invalidates the sign-in codes waiting for those identifiers,
which would open a session after the ones it ended, and cancels every identifier change the identity has pending (see
[Changing identifiers](identifier-changes.md)); a registration ends no session and leaves them. The identifiers are
those its row holds, read again inside the transaction, so a model you loaded with only some columns, or before its
identifier changed, outdates them all. A guard whose provider's configured model reads another table binds its links and
codes to the identities there, so they are left alone.

A stored identity gets one query-builder update of its password column (and `updated_at` when the model keeps
timestamps) on its own row, without its scopes: nothing else you changed on the model is saved or discarded, and no
model event fires, so an observer neither cancels the write nor revokes again behind it
(`RevokeSessionsOnPasswordChange` does not undo the session a change kept). The model then holds the new hash. The hash
is bound into that update as any Eloquent write binds it: every query listener sees it, and a failed update's
`QueryException` carries it in `getBindings()` and in the SQL its message quotes, unless the connection sets
`mask_bindings_in_exception_messages` (an option of recent Laravel versions). That option masks only the SQL: the
driver's own message, which PostgreSQL's `DETAIL` can fill with the failing row, is kept. Keep query logs and error
reports as you keep the hashes themselves. Only a registration may set the password of an identity not stored yet, which
is then inserted with `save()`; a model event that cancels that save throws a `LogicException`. A registration sets only
a first password: given a stored identity, it updates the row only while its password column is `null` or empty, in the
same statement, and throws a `LogicException` otherwise, since replacing a password without ending any session would be
a change that leaves a stolen session signed in. So does a change or a reset of an identity not stored, or one whose row
is gone, and an identity that is not an Eloquent model; a non-human identity (`MachineIdentity`) has no password and
throws an `InvalidArgumentException`.

`PasswordSet` reports the password set, with the flow, once the transaction commits on the identity's connection, and
never for one rolled back; its context names the guard, the client and the identity, and, for a change or an
establishment, the session kept. Called inside a transaction of yours, the hash, the cutoff and the revocations are part
of it, and every event waits for its commit. When the identity lives on another connection than the sessions (the
storage connection), the sessions are revoked in their own transaction, which commits inside the identity's: a failure
after it leaves the sessions revoked and the password unchanged, so more is ended, never less, and calling again
finishes the job. The automatic rehash on sign-in never fires `PasswordSet`.

## Password reset

A reset proves control of an identifier with a link's token or a one-time code, then sets the new password and ends
every session of the identity, through every guard, in one transaction. The application owns the routes, the forms and
the messages:

```php
use Illuminate\Http\Request;
use SineMacula\Laravel\Authentication\Codes\Enums\CodeRequestStatus;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Http\RequestBody;
use SineMacula\Laravel\Authentication\Passwords\Enums\ResetStatus;

Route::post('/password/forgot', function (Request $request) {
    $answer = Auth::passwords('api')->sendResetLink($request->only('email'), ClientContext::fromRequest($request));

    return in_array($answer->status, [CodeRequestStatus::RATE_LIMITED, CodeRequestStatus::DELIVERIES_EXHAUSTED], true)
        ? response()->json(['message' => 'Too many requests.'], 429)->header('Retry-After', (string) $answer->retryAfter)
        : response()->json(['message' => 'If the address is registered, a link is on its way.'], 202);
});

Route::post('/password/reset', function (Request $request) {
    // The body's email, token and password, never the query string.
    $result = Auth::passwords('api')->reset(RequestBody::fields($request), ClientContext::fromRequest($request));

    return match ($result->status) {
        ResetStatus::RESET             => response()->noContent(),
        ResetStatus::PASSWORD_REJECTED => response()->json(['violations' => array_map(fn ($v) => $v->value, $result->violations)], 422),
        ResetStatus::RATE_LIMITED      => response()->json(['message' => 'Too many attempts.'], 429)->header('Retry-After', (string) $result->retryAfter),
        ResetStatus::INVALID           => response()->json(['message' => 'The link is invalid or has expired.'], 422),
    };
});
```

`sendResetLink($input, $client)` sends a link to the identifier the input names under the guard's password identifier
(`email` unless the guard sets another, see [Sign-in](configuration.md#sign-in)); `sendResetCode($type, $input,
$client)` sends a code to the identifier the input names under `$type` (`phone`, say), which must have a registered
normaliser (see [Identifiers](identity-models.md#identifiers)). Both do the same work for every identifier, so the
answer, the statements and the time are the same whether or not anyone holds it: the guard must allow the `password`
method (`method_not_allowed` otherwise), the identifier must be one its type's normaliser accepts
(`identifier_invalid`), the identifier, in normal form, and the IP address must have requests left under the
`password_reset_request` limits (`rate_limited`, counted on every request and never given back), no link or code may
have been issued for it within the codes' `resend_cooldown_seconds` (`rate_limited` with the seconds left), and its
delivery window must allow another delivery (`deliveries_exhausted`, with the wait until the window ends). Then a token
or a code is issued for the identifier, whoever holds it, and its delivery queued (see [One-time
codes](configuration.md#one-time-codes) for the delivery queue): the answer is a `CodeRequest`, `sent` with when it
expires, when another may be requested for the identifier (`resendAvailableAt`, the same for an identifier no one holds)
and, for a code, the challenge id its reset names (a resend of a live code keeps it). A link request answers with the
code requests' type as well (`CodeRequest` and `Codes\Enums\CodeRequestStatus`, as the route above imports): a reset
link's token is issued and limited by the same engine as a code, is its own challenge (its answer carries no challenge
id), and the answer has the same statuses. A newer link or code replaces the one before, which stops working at once. No
identity is looked up during the request. Refusals are reported by `AuthenticationFailed` with the flow
`password_reset`.

The job reports the outcome, never the answer: `PasswordResetRequested` just before it sends, or `AuthenticationFailed`
(flow `password_reset`) with the reason when the request reaches no one, each with the client that asked (see
[Events](events.md#events)).

The queued job alone decides, later, who receives it: the identity the guard's provider finds by the identifier, read on
the write connection, that is not a `MachineIdentity`, is active, holds exactly that identifier (its own, in normal
form, compared byte for byte, through `HasVerifiableIdentifiers` when it implements it and otherwise the model attribute
named after the type, so an account found only by a look-alike the column's collation matches gets nothing), and, when
the guard requires verified identifiers and the identity can report them, has it verified. Anyone else, or no one, is
sent nothing, and the caller is never told. The job sends and reports nothing for a token or code that was used,
replaced or has expired since.

A link's token is 32 random bytes, base64url-encoded (43 characters), that works once for
`passwords.reset.link_ttl_seconds` (300 to 86400, an hour by default); a reset code is a one-time code of the
`authentication.codes` length, lifetime and attempts. Both live in the codes' table, stored only as a keyed hash, bound
to the guard, the identifier's type and normal form, and their purpose, so a token never checks as a code, a reset code
never signs anyone in, and neither works through another guard. Codes are delivered through your `OneTimeCodeSender`
with the purpose `CodePurpose::PASSWORD_RESET`. Links are delivered through the bound `PasswordResetLinkSender`. The
default, `NotifyingResetLinkSender`, sends Laravel's own `ResetPassword` notification through the identity's
`sendPasswordResetNotification($token)` (`CanResetPassword`), so its `createUrlUsing()` and `toMailUsing()` hooks shape
the link and the mail. That notification links with the identity's email address and no guard, so serve one reset route
per guard; it states the expiry of `auth.passwords.<broker>.expire`, so keep that in step with `link_ttl_seconds`. While
it is bound, a guard whose password identifier is not `email` is refused a link with an `InvalidArgumentException`
before anything is counted (`authentication:check` warns about it), and an identity that does not implement
`CanResetPassword` fails the delivery job with a `LogicException`. Bind your own sender to word the message, carry the
guard or reach another identifier:

```php
use SineMacula\Laravel\Authentication\Contracts\PasswordResetLinkSender;
use SineMacula\Laravel\Authentication\Passwords\PasswordResetLink;

final class ResetLinkMailer implements PasswordResetLinkSender
{
    public function send(PasswordResetLink $message): void
    {
        // $message->token() is a Secret: reveal it only into the link's fragment, which a browser never sends to a
        // server, so no access log, proxy or Referer header records it; the reset page posts it back in the body.
        $url = url("/{$message->guard}/password/reset") . "#token={$message->token()->reveal()}&{$message->type}=" . urlencode($message->identifier);

        Mail::to($message->identifier)->send(new ResetLinkMail($url, $message->expiresAt));
    }
}

$this->app->singleton(PasswordResetLinkSender::class, ResetLinkMailer::class);
```

`reset($input, $client)` takes the identifier under the guard's password identifier, the `token` and the new `password`;
`resetWithCode($type, $input, $client)` the identifier under `$type`, the `code`, the `challenge` the code was sent for
and the `password`. A token or a code must reach the API only in a request's body, never its URL, which access logs,
proxies and `Referer` headers record: `RequestBody::fields($request)` reads the request's JSON or form fields and
ignores the query string, so pass what it reads, as the route above does. Link to a page of yours that carries the token
in the URL's fragment (`https://app.example/reset#token=...`), which a browser never sends to a server, and have the
page post it in a JSON body, as the mailer above does; with Laravel's notification, `ResetPassword::createUrlUsing()`
builds that link. There is no lookup of a reset's status (whether a token is still valid, or whose it is): it would tell
anyone holding or guessing a token, or an identifier, what a reset's answer deliberately does not, and a reset submitted
with an expired or spent token answers `invalid`. The identifier as given and the IP address are counted under
the `password_reset` limits before anything else, so a flood of guesses never reaches the hasher or your
breached-password checker; a reset that succeeds gives its slots back. The rest runs inside the guard's credential
timebox (see [Credential validation timing](configuration.md#credential-validation-timing)): a missing or malformed
identifier, token, code, challenge id or password is `invalid`, and a code naming another challenge than the live one
spends no attempt; a password the policy rejects is `password_rejected` with its violations, and spends nothing; then
the identity is looked up and, in one transaction, the token or code is checked whatever the identity, a code counting
its attempt as a sign-in does. The transaction locks the identity's row before it touches the proof, as a password
change does, so a reset and a change of the password or of an identifier racing on one identity wait for each other
instead of failing, and decides again on the row as locked whether the identity may reset, so a deactivation committed
since the lookup counts. A refused proof is `invalid` (an expired or exhausted one included) and its attempt stays
counted; a proof accepted for no identity, or one the job would not have sent to, is `invalid` and stays unspent; a
proof accepted for an eligible identity is spent with the new password in the same transaction, set as `set()` sets it
with `PasswordFlow::RESET` (see [Setting a password](#setting-a-password)): every session of the identity ended, its
cutoff moved, its pending identifier changes ended, every other reset link and code and every sign-in code for its
identifiers invalidated, through every guard whose provider returns it (a provider whose configuration names no model is
assumed to), and `PasswordSet` reported once that commits. Only a reset returns before the timebox ends. The result is a
`ResetResult`: `reset` with how many sessions were `revoked`, `invalid`, `rate_limited` with `retryAfter`, or
`password_rejected` with `violations`. `AuthenticationFailed` (flow `password_reset`) says why a reset failed:
`rate_limited`, `invalid_credentials`, `code_expired`, `code_exhausted`, `link_expired`, `machine_identity`,
`identity_inactive` or `identifier_unverified`; the result never does. A reset signs no one in and verifies no
identifier.

On a cookie application the reset flows make no same-site check, unlike sign-in and refresh (see [Refresh token
cookie](refreshing.md#refresh-token-cookie)). None reads or sets the refresh cookie or signs anyone in, so a cross-site
page that makes a browser send one gains no authority the same request sent directly would lack, and cannot read the
answer. Such a page can still have its visitors' browsers request links or codes, or guess codes, from their IP
addresses: the `password_reset_request` and `password_reset` limits per identifier, and each code's attempts, bound that
whatever address a request comes from. To refuse cross-site reset requests anyway, check
`Auth::refreshTransport($guard)->isSameSiteRequest($request)` in your routes first.

Spending the proof with the password and the revocation needs one transaction, so the identity must live on the session
model's connection (which the codes' table shares): a guard whose provider's model is on another throws a
`LogicException` naming both connections from a request for a link or code and from a reset, before anything is counted
or issued, and `authentication:check` warns about it. A provider whose configuration names no model (a custom
`Auth::provider()` driver) cannot be checked in advance: its identity is checked once a reset's proof is accepted, so
only someone holding a valid link or code ever sees the refusal, and the proof stays unspent. Of two resets with one
token or code exactly one resets; a reset that loses to a newer link or code is `invalid`; and any failure after the
proof is accepted undoes the proof, the password, the cutoff and the revocations together: at once outside a transaction
of yours, and inside one once you roll it back.

Inside a transaction of yours the reset's transaction is nested in it: a refused proof completes it with its attempt
counted, kept only when you commit; a proof accepted for no identity that may reset rolls back only what the reset
wrote, so the proof stays unspent and your own writes stay; and a deadlock or serialisation failure, or on MySQL and
MariaDB a lock wait timeout, reaches you as Laravel's `Illuminate\Database\DeadlockException` with your transaction
level restored. Rolling your transaction back after an `invalid` result gives the code's attempt back, and the
reset's `password_reset` counts too while `rate_limits.connection` is the storage connection (its default), so a caller
that rolls back on every `invalid` result (by throwing a validation exception inside the transaction, say) lets codes
be guessed without either limit: commit after an `invalid` result, or point `rate_limits.connection` at a connection of
its own (see [Rate limits](configuration.md#rate-limits)). On MySQL and MariaDB a deadlock has already rolled your
whole transaction back, but after a lock wait timeout (MySQL rolls back only the statement that timed out) or a
serialisation failure that leaves your transaction open, what the reset wrote before it may still be in your
transaction: the new password, the spent proof, the cutoff and some of the revocations. Never commit after the
exception: roll your whole transaction back and retry it. PostgreSQL's `lock_timeout` is no concurrency error to
Laravel: it reaches you as the `Illuminate\Database\QueryException` the database raised, with the reset already
rolled back to its savepoint and your transaction level restored. Outside one, a concurrency failure rolls the reset
back and is thrown as the database raised it.

The package does not use Laravel's password broker, and does not dispatch Laravel's `PasswordReset` event (in Laravel
that is your controller's). The broker answers differently for an unknown address, sends inline, can spend one token
twice, reads its tokens from a replica, keys tokens by email address only and limits per address only; adapting it would
mean replacing every behaviour it has (see `docs/design/passwords.md`). If you keep Laravel's broker instead,
`RevokeSessionsOnPasswordReset` still answers its `PasswordReset`; do not combine the two flows.
