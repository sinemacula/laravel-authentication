# Passkeys

## Purpose

This note records how a guard's passkeys (WebAuthn credentials) are registered, used to sign in usernameless, verified
as a further factor, listed and removed: the ceremonies, the single-use challenges they answer, the relying party every
passkey is scoped to, the sign counter rule against a cloned authenticator, and what is reported. The cryptographic
checks are `web-auth/webauthn-lib`'s; everything around them (storage, challenges, the counter, the session) is the
package's.

## Invariants

- A guard's relying party (`Passkeys\RelyingParty`) is its `passkeys` block over
  `authentication.passkeys.relying_party`, a key present at guard level winning: `id` a lower-case host name that is not
  an IP address, `name` non-empty (by default `app.name`), `origins` a non-empty list of exact origins, each
  `https://host[:port]` or `http://localhost[:port]`, whose host is the id or a subdomain of it, or an Android app's
  `android:apk-key-hash:<hash>` (the base64url SHA-256 of its signing certificate, matched exactly). Anything else, or
  an unknown key, fails closed with an `InvalidArgumentException` naming the guard and the key, on every call (nothing
  is cached). The public suffix list is not consulted: the application must not name a public suffix.
- Every passkey records the relying party id it was registered for, and a guard reads, uses, lists and removes only the
  passkeys of its own id. A passkey is found by the SHA-256 hex digest of its raw credential id (unique across all
  relying parties), since an id of up to 1023 bytes is longer than an index can hold; the id itself is kept in full.
- A passkey belongs to a saved Eloquent identity that is not a `MachineIdentity`, recorded as sessions record their
  owner: its morph class and its key as a string. A machine identity is refused with an `InvalidArgumentException`
  (it has no interactive sign-in), an identity that is not a model or has no key with a `LogicException`.
- Every ceremony's options carry 32 random bytes as the challenge, require user verification (a factor's may only prefer
  it, when its caller asks), and are stored with the challenge in `passkey_challenges`, bound to the purpose
  (`register`, `sign_in`, `factor`), the guard, the relying party id, for a registration or a factor the identity, and
  for a factor (or a registration given one) the `ProofBinding`'s session and purpose. An answer uses the challenge up
  with one conditional `UPDATE` that sets `consumed_at`, matching the ceremony, guard, relying party and owner,
  `expires_at > now` and `consumed_at IS NULL` (after a writer `SELECT` that reads the options and against which every
  binding column, the session and purpose included, is compared), before the answer is verified, so of two answers only
  one uses it and a failed answer burns it; the other is told the challenge was used. The row is kept, not deleted. A
  challenge lives `challenge_ttl_seconds` (30 to 600, 300 by default), which is also the options' `timeout`, and is
  pruned once it has been expired, used or not, for one more lifetime. The binding is checked before the state is: a
  challenge that records another ceremony, guard, relying party, owner or binding answers as not found, never as used or
  expired, so a response learns the lifecycle of its own challenge only. Used means a response was submitted to the
  challenge, not that it authenticated.
- Registration asks for a discoverable credential (`residentKey: required`), `attestation: none`, and ES256, EdDSA
  (when sodium is loaded) and RS256, excluding the identity's passkeys. The statement formats webauthn-lib checks
  without further dependencies are accepted for their internal consistency (`none`, `packed`, `fido-u2f`,
  `android-key`, `tpm`, `apple`), since under `none` a browser may pass an authenticator's statement through; no trust
  path or metadata is evaluated and every passkey is recorded as unattested.
- An identity's passkeys for a relying party share one user handle: 32 random bytes the first one was registered under,
  read back (on the writer) when the options of every later registration are handed out. It carries no personal data
  and does not depend on `app.key`. Registrations whose options were handed out before the first completed (on two
  sessions or in two tabs) may store two handles; each passkey is checked against its own.
- A registration and an assertion must come from one of the relying party's origins, unframed: client data with
  `crossOrigin: true` is refused by `WebAuthn` itself, with or without `topOrigin`, since webauthn-lib's
  `CheckTopOrigin` only acts when the browser names a `topOrigin`, which WebAuthn Level 2 browsers do not.
- An assertion must come from one of the relying party's origins, unframed, with the relying party id's hash, user
  presence, user verification where the options required it, a valid signature over the challenge, and the passkey's
  own user handle (usernameless, the answer must carry it; for a factor the identity is known, so the passkey's handle
  is the one checked, and the passkey must be one the options allowed).
- The sign counter rule (`Passkeys\SignCounter`), with `s` stored and `p` presented: `s = 0` and `p = 0` accepted, the
  count stays 0; `p > s` accepted, the count set to `p` by `UPDATE ... WHERE id = ? AND sign_count = s`, so of two
  assertions read against one count only one moves it; anything else refused as `passkey_counter_regressed`, with
  nothing written, so a clone cannot lock the genuine authenticator out. webauthn-lib's own counter check is replaced by
  `DeferredCounterCheck`, which accepts everything. On MySQL an update that matches but changes nothing reports no row,
  so a `0`/`0` use whose update reports none is accepted when the writer still holds the passkey at 0: it has no count
  to race for, but a passkey removed while its sign-in was in flight is refused as a lost race is, so no session starts
  after the removal (and after `RevokeSessionsOnPasskeyRemoval`) committed.
- Every read that decides a ceremony (challenge, passkey, the identity's passkeys and handle) is on the write
  connection; every write is one conditional statement (registration an `insertOrIgnore` on the digest, so a duplicate
  is `already_registered` without a caught violation). A registration and a removal run the factor gate and that
  statement in one transaction on the passkey's connection, so the gate's own writes there commit or roll back with
  the passkey's row.
- The owner columns are matched in the statement and then compared exactly (`PasskeyOwner::owns()` and the relying party
  id for a passkey found, listed or removed; for a challenge used up, its recorded ceremony, guard and relying party as
  well as the type and key), since a column's collation, such as MySQL's default `_ci`, can count distinct values like
  `alice` and `Alice`, or guards `api` and `API`, as equal.
- Events report writes once committed on the passkey's connection (`AfterCommit`), to the dispatcher bound when the
  commit runs them (the guard's context's for the service, the container's for `PasskeySignIn`): `PasskeyAdded`,
  `PasskeyUsed`, `PasskeyRemoved`, each a `ContextEvent` with the guard, the client, the owner, the method `passkey` and
  the passkey's id in `credentialId`. No event, summary or exception carries a credential id, public key, user handle or
  count.

## Success Path

- Registration: `registrationOptions($identity, $userName, $client, $displayName)` writes a `register` challenge;
  `register($identity, $challenge, $credential, $client, $name)` uses it up, parses the browser's `PublicKeyCredential`
  (JSON or decoded), runs webauthn-lib's attestation ceremony against the stored options and the relying party, inserts
  the passkey (name cleaned and cut to 255 characters, only WebAuthn's own transports kept) and answers
  `PasskeyRegistration::registered()` with its `PasskeySummary`; `PasskeyAdded` once committed.
- Sign-in: `signInOptions()` reserves a slot on the client's IP address under the guard's `passkey_options` limit (never
  given back; its `per_identifier` must be `null`, as there is no identifier, and `AttemptLimits` refuses any other
  value) and writes a `sign_in` challenge naming no credential. `Auth::sessions()->signIn('passkey', ['challenge' =>
  ..., 'credential' => ...], $context)` runs the session service as for any method: no identifier, so the `sign_in`
  limit counts only the IP address; inside the credential timebox `PasskeySignIn` uses the challenge up, finds the
  passkey, loads its owner through the guard's provider (`retrieveById`, the very model recorded), takes a slot on the
  owner's account limit, verifies the assertion and applies the counter rule; `PasskeyUsed` once the use is committed,
  whether or not the session service then admits the owner. The session records the method `passkey` and no identifier
  type.
- Factor (the seam for a further-factor package): `factorOptions($identity, $binding, $credentialIds)` checks the
  `ProofBinding` names the identity, this guard and a session, and writes a `factor` challenge bound to that session and
  purpose, allowing only the named credential ids (canonical unpadded base64url) the identity holds for the relying
  party, compared exactly, or answers `null`, writing nothing, when none is left. User verification is required, or
  preferred when the caller asks. `verifyFactor($identity, $binding, $challenge, $credential, $client)` uses up only a
  challenge of that binding, refuses a passkey the challenge did not allow, applies the same checks for that identity
  and answers `PasskeyFactorResult::verified()` with a `PasskeyFactorAssertion`: the passkey's id and credential id, the
  `ObservedProperties` its authenticator data showed (never what the ceremony asked for), the time and the passkey's
  summary as its use left it, with `PasskeyUsed`. It counts nothing and reports no failure: the factor's outcome is the
  further-factor package's.
- Factor gate: before `registrationOptions()` issues a challenge it asks `startingRegistration()` (identity, guard,
  binding, client, pending credential), which throws to refuse, issuing nothing, or answers a deadline that caps the
  challenge's expiry and the options' timeout, in whole seconds rounded down; a deadline already passed is a
  `LogicException`. Registration and removal ask the bound `Contracts\PasskeyFactorGate` inside the transaction on the
  storage connection that inserts or deletes the passkey's row, before the write: `registering()` with the identity, the
  guard, a `RegisteredPasskey` (id, credential id, relying party id, observed properties, time), the binding the options
  were issued with, the cleaned name, the call's `ClientContext` and the pending credential, if one was handed in, which
  may answer a `PasskeyFactorAssociation`; `removing()` with the identity, the guard, the passkey's id and credential id
  and the call's `ClientContext`, which may answer the factor package's completion of the removal. The client is a plain
  value the registration or removal was given, so a gate's own `satisfy()` or `factorRemoved()` judges, reports and
  records it and never reads the guard's request. A gate that throws refuses the change, rolled back whole. The
  association may carry the factor package's completion of the registration (`completion`), and both completions reach
  the caller untouched (`PasskeyRegistration::$factor->completion`, `PasskeyRemoval::$completion`): they are opaque
  `?object`s, so the factor package's own result (its judgement of the current session again through `factorChanged()`
  after a registration under a policy that now asks for a further factor, or `factorRemoved()`'s `FactorRemoval` after a
  removal, each with any new pending credential) reaches its client without this package naming its type. A credential
  inserted by another while the gate ran rolls the change back and answers `already_registered` with no association; a
  passkey deleted by another answers `PasskeyRemoval::notRemoved()`, with no completion. The default,
  `Passkeys\NoPasskeyFactors`, associates nothing, completes nothing and refuses nothing.
- Registration on a pending sign-in (a bootstrap enrolment): the options are asked with a `ProofBinding` naming the
  pending session, and `register(..., $client, pending: PendingCredential::extract($request))` hands in that sign-in's
  pending credential (the `Secret`, `pending_invalid` for a malformed field, or the application's own value; any other
  `FailureReason` is an `InvalidArgumentException`, and an identity off the storage connection a `LogicException`, both
  raised before the challenge is used up; `null` is an ordinary registration). A cookie application's client that did
  not come from a page of its own site is `cross_site_request` first (`SessionPreconditions::crossSite()`, before the
  pending session is read or the gate asked); an ordinary registration is not judged, since it sets no cookie and acts
  for an active session. Then, in the registration's transaction and before the gate is asked or a row written, the
  package locks the identity's row (`IdentityLock`) and then the pending session's row (`PendingLookup`, the lookup the
  pending-session actions use), both held to the end of the transaction, and proves the credential names a live pending
  session of this guard (pending, unrevoked, unexpired, the secret matching, its owner the one the provider returns)
  whose owner is this identity and, when the challenge records a binding, the very session it names. The credential
  never retargets a bound challenge. Any failure is `pending_invalid`, the same answer whichever check failed, with no
  gate call, no passkey row and no `PasskeyAdded`. The gate then receives the credential as a `Secret` and completes the
  session's factor itself with `satisfy()`, which locks the same session row again in the same transaction. The lock
  order is the package's: the identity's row, then the session's row, then the gate's own factor locks, then the
  passkey's row, and the session's proofs after its row. A refusal from `satisfy()` is answered, not thrown, and
  completion may leave the session pending (another factor still outstanding), so a gate that requires completion checks
  the result and throws to roll the whole registration back. Both refusals are reported once, as a refused pending
  action is, with Laravel's `Failed` and `AuthenticationFailed` for the sign-in flow carrying the identity and the
  call's client and never the credential; the gate's own `satisfy()` reports its own refusals, and a package refusal
  never reaches the gate, so nothing is reported twice. `PasskeyAdded`, like the gate's activation reports, waits for
  the commit, and a concurrent duplicate insert discards them all. The challenge is used up whatever the outcome, a
  pending refusal included, so a retry needs fresh options. A pending session revoked while a registration waits on its
  row is found revoked once the revocation commits (`ConcurrentPasskeyTest`).
- Management: `passkeys($identity)` lists summaries oldest first, built on `query($identity)`, the public Eloquent query
  of those passkeys, which holds to the exact owner and relying party in SQL (`ExactMatch`); `credentialIds($identity)`
  lists the stored credential ids oldest first (public WebAuthn data, whose association with the identity stays the
  application's to access-control); `remove($identity, $id, $client)` finds the identity's passkey of the relying party,
  asks the gate, deletes it with one conditional `DELETE` and reports `PasskeyRemoved` from the call that removed it,
  answering a `PasskeyRemoval` (`isRemoved()`, and the gate's `completion`). The optional
  `Listeners\RevokeSessionsOnPasskeyRemoval` then ends the identity's sessions (`factor_removed`, through
  `credentialRemoved()`). A passkey the factor package associated as a factor is removed the same way, and the factor
  package then calls the session service's mandatory `factorRemoved()` in the same change (from its gate's
  `removing()`), which judges the current session again without that factor; registered alongside it, the listener still
  ends every session on any passkey's removal, so an application with a factor package registers it only if it wants
  that.

## Failure / Edge Cases

- Registration answers a `PasskeyRegistration` whose status (`PasskeyRegistrationStatus`) is `challenge_invalid`
  (unknown, malformed, or another guard's, relying party's, purpose's or identity's challenge), `challenge_expired` (the
  identity's own, unanswered in its lifetime), `challenge_used` (a response was submitted to it before, whether or not
  that registered a passkey), `response_invalid` (malformed or not verified, an assertion included) or
  `already_registered` (the digest exists, for anyone), with no passkey. Given a pending credential, also
  `cross_site_request` and `pending_invalid` (see the registration on a pending sign-in above), each with no passkey.
- A factor is refused with `PasskeyFactorResult::failed()` and its reason, unconcealed: `passkey_challenge_invalid`
  (unknown, malformed, or another identity's, guard's, session's or purpose's challenge), `passkey_challenge_expired`
  (its own, unanswered in its lifetime), `passkey_challenge_used` (submitted to before, whether or not that verified),
  `invalid_credentials` (malformed, not verified, not a passkey the challenge allowed, or not the identity's passkey) or
  `passkey_counter_regressed`.
- A sign-in fails as `passkey_challenge_invalid` (unknown, malformed or another guard's challenge),
  `passkey_challenge_expired` or `passkey_challenge_used` when its challenge cannot be used, in the result too (a
  usernameless challenge has no owner and is used up before any credential is looked up, so these reveal the challenge's
  lifecycle, never an account; the client starts again), and otherwise as `invalid_credentials`: a malformed answer, a
  passkey of no or another relying party, an owner the provider does not return as recorded, an account with no attempts
  left (the event says `account_rate_limited`, and the assertion is not checked), or an assertion that does not verify.
  A regressed counter is `passkey_counter_regressed` on the event and `invalid_credentials` in the result (a concealed
  reason, see `FailureReason::isConcealed()`).
- Enumeration: sign-in names no identifier, and every refusal that could tell one passkey or account from another (the
  `invalid_credentials` cases above and a regressed counter) gives the same result and takes the whole credential
  timebox, whether or not an owner was looked up; `signInOptions()` does no identity work. The one-time codes, API keys
  and client credentials are held to the same criterion (`one-time-codes.md`, `machine-credentials.md`).
- `signInOptions()` past its limit throws `ThrottleRequestsException` (429, `Retry-After`) and writes nothing; its
  message, `Too Many Attempts.`, is translated into the application's locale.
- webauthn-lib reports malformed input and failed checks by throwing exceptions of every kind, and PHP warnings on
  input of the wrong shape, which Laravel's error handler raises as exceptions; `WebAuthn::refusing()` turns any of them
  into a refusal. Its steps read only the answer, the options and the stored credential, so nothing else is hidden; a
  database error elsewhere propagates as a server error.
- A rolled-back caller transaction on the passkey's connection rolls back the challenge's use, the passkey's insert or
  update, and their events.

## Implementation Anchors

- `src/Passkeys/PasskeyService.php`, `src/Passkeys/PasskeySignIn.php`, `src/Passkeys/PasskeyAssertions.php`,
  `src/Passkeys/PendingRegistration.php`, `src/Passkeys/UnheldPendingSession.php`, `src/Sessions/PendingLookup.php` (the
  pending lookup shared with `PendingSessions`).
- `src/Passkeys/PasskeyRegistration.php`, `src/Passkeys/Enums/PasskeyRegistrationStatus.php`,
  `src/Passkeys/PasskeyFactorResult.php` (see `outcomes.md`).
- `src/Passkeys/WebAuthn.php` (webauthn-lib: options, parsing, ceremonies), `src/Passkeys/DeferredCounterCheck.php`,
  `src/Passkeys/SignCounter.php`.
- `src/Passkeys/PasskeyChallenges.php`, `src/Passkeys/PasskeyCredentials.php`, `src/Passkeys/PasskeyOwner.php`,
  `src/Passkeys/RelyingParty.php`.
- `src/Contracts/PasskeyFactorGate.php`, `src/Passkeys/NoPasskeyFactors.php`, `src/Passkeys/RegisteredPasskey.php`,
  `src/Passkeys/PasskeyFactorAssociation.php`, `src/Passkeys/PasskeyRemoval.php`,
  `src/Passkeys/PasskeyFactorAssertion.php`.
- `src/Models/Passkey.php`, `src/Models/PasskeyChallenge.php`,
  `database/migrations/2026_04_06_000004_create_passkeys_table.php`,
  `database/migrations/2026_04_06_000005_create_passkey_challenges_table.php`.
- `src/Events/PasskeyAdded.php`, `src/Events/PasskeyUsed.php`, `src/Events/PasskeyRemoved.php`,
  `src/Listeners/RevokeSessionsOnPasskeyRemoval.php`.

## Authoritative Tests

- `tests/Feature/Passkeys/PasskeyServiceTest.php`, `tests/Feature/Passkeys/PasskeySignInTest.php`,
  `tests/Feature/Passkeys/PasskeyAssertionsTest.php`, `tests/Feature/Passkeys/PasskeyRoutesTest.php` (over HTTP).
- `tests/Feature/Passkeys/PasskeyChallengesTest.php` (each challenge answers only its own ceremony, guard, relying
  party, owner and binding, whatever the collation), `tests/Feature/Passkeys/PasskeyCredentialsTest.php`,
  `tests/Feature/Passkeys/PasskeyOwnerTest.php`.
- `tests/Feature/Http/LocalizedMessagesTest.php` `testThrottledSignInOptionsAreInTheLocale`
- `tests/Feature/Passkeys/WebAuthnTest.php`, `tests/Unit/Passkeys/RelyingPartyTest.php`,
  `tests/Unit/Passkeys/SignCounterTest.php`, with the software authenticator
  `tests/Fixtures/Passkeys/VirtualAuthenticator.php`.
- `tests/Unit/Passkeys/PasskeyRegistrationTest.php`, `tests/Unit/Passkeys/PasskeyFactorResultTest.php`,
  `tests/Unit/Passkeys/PasskeyRemovalTest.php`, `tests/Unit/Passkeys/PasskeyFactorAssociationTest.php`,
  `tests/Integration/Passkeys/PasskeyOutcomesTest.php` (what each outcome wrote).
- `tests/Integration/Passkeys/PasskeyFactorChangesTest.php` (the gate's work and the passkey's row as one change),
  `tests/Fixtures/Passkeys/RecordingPasskeyFactorGate.php`.
- `tests/Feature/Sessions/PendingLookupTest.php` (the pending lookup).
- `tests/Integration/Passkeys/ConcurrentPasskeyTest.php` (races on PostgreSQL and MySQL),
  `tests/Integration/Passkeys/ReplicaPasskeysTest.php`, `tests/Integration/Migration/PasskeyTablesSchemaTest.php`.
- `tests/Performance/PasskeyQueryBudgetTest.php` (query budgets and the timebox),
  `tests/Performance/PasskeyEnumerationTest.php` (the enumeration criterion against a slow identity store).
- `tests/Feature/Sessions/MachineIdentitySignInTest.php` (`testAPasskeyWhoseOwnerBecameAMachineIsRefused`).

## Change Triggers

- A new ceremony, purpose or column; a change to the counter rule or to what an assertion must prove.
- Accepting attestation (trust paths or metadata), or offering another algorithm.
- A webauthn-lib major version, or a change to how it reports refusals.
