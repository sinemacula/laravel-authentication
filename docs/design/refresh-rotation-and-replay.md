# Refresh Rotation and Replay

## Purpose

This note documents the package's refresh-token contract. Access tokens are self-verifying JWTs; refresh tokens are
signed JWTs bound to a session row, which holds the session's refresh credential, its deadlines, and its revocation
state. Every refresh rotates that credential, honours the token it replaced for a short grace window, and treats any
other rotated token as a replay that revokes the session.

## Invariants

- Refresh tokens stay signed JWTs and are bound to a session via `sid`. A rotation id is only usable inside a token
  signed with the guard's key and carrying the guard's `client_id`.
- The token carries a plaintext rotation id in `jti`. The session row stores only SHA-256 digests: `refresh_key` for the
  current id and `previous_refresh_key` for the id it replaced, with `refresh_rotated_at` recording when it was
  replaced. Every comparison against a stored digest is constant-time.
- A session's first rotation id is random (`RefreshTokenHasher::generate()`). Each rotation replaces the current id `R`
  with `RefreshTokenHasher::successor(R)`, an HMAC-SHA256 of a fixed label keyed by `R`. Successors are deterministic so
  that a retry of `R` can be handed the current id again without the server storing any id in plaintext; knowing a
  future id gives nothing away, because it is only usable inside a signed token, and the row's digests reveal no id.
- One time, `$now`, is taken per exchange once its issuance guard is written, and cut to the whole second (the
  precision every session timestamp is stored at). Every check, every value written, and both issued tokens' `iat` use
  it, so a proof or issuance the guard waited for is never later than the exchange's `iat`. Application servers are
  expected to keep synchronised clocks.
- A session has an idle deadline, required, and an absolute deadline, which is `null` when the application sets no
  absolute limit and the sign-in supplied no deadline of its own. A session has ended from the second either deadline
  names, or when the idle one is missing (`SessionDeadlines::hasEnded()`, the one rule shared by refresh, the bearer
  path, sign-in pins, and issuance); one with no absolute deadline ends only when it goes idle. A rotation moves the
  idle deadline to `idleDeadline($now, absolute)`, the idle lifetime from `$now` capped at the absolute deadline when
  there is one, and never writes the absolute deadline, so it is kept across rotations, `null` included: a refresh
  never adds or extends one. A refresh token expires at the earlier of the two deadlines (the idle one alone without an
  absolute one), and an access token after the access lifetime but never after the session's end, from which the
  bearer path rejects it, so no token outlives its session even when the idle lifetime is shorter than the access
  lifetime.
- The rotation is a single compare-and-swap `UPDATE` on the session's own connection that applies only while the row
  still holds the presented id as current, is active and not revoked, and has both deadlines exactly as they were
  loaded (equality on the raw stored values, exact because the columns are whole-second; a `null` absolute deadline is
  matched as `IS NULL`, which the query builder writes for a `null` value, on SQLite, PostgreSQL and MySQL alike). It
  records the presented digest as previous, `$now` as the rotation time, the successor's digest as current, and the new
  idle deadline. There is never more than one swap per exchange.
- The new pair is issued before the swap, and returned only once the swap has committed. A failure while issuing
  (signing, randomness, an identifier that cannot be read) therefore happens before anything is written and leaves the
  presented refresh token valid.
- A grace retry writes no rotation state: no swap, and the digests, rotation time, and deadlines stay as they are. The
  grace window is anchored at the real rotation, so retries can never extend it.
- Revocation marks the row (`revoked_at`, `revoked_reason`) and clears both digests in one guarded `UPDATE` that only
  applies to a row that is not yet revoked; it never deletes the row. It is idempotent and keeps the first
  revocation's time and reason. `SessionRevoked` is dispatched only by the call that revoked the session, and only once
  the revocation is committed on the session's own connection: at once when that connection has no open transaction,
  when its transaction commits otherwise, and never when that transaction is rolled back. A transaction open on another
  connection neither delays nor cancels it, because the revocation was not written in it.
- Refresh reads session state live on every exchange, from the write connection, so a lagging read replica cannot serve
  a stale digest, rotation time, deadline, or revocation. The session lookup, the locking re-read, and every state read
  (`getRevokedAt()`, both deadlines, `getRefreshKey()`, `getPreviousRefreshKey()`, `getRefreshRotatedAt()`) run inside
  `WriteConnection::during()`, so a session that derives any of them from a relation (eager-loaded or not) or another
  table reads it from the writer too. So do the deadline reads that cap the issued pair's `exp`, on a rotation, a grace
  retry, and direct issuance alike. A session loaded without one of these columns throws a `LogicException` instead of
  being admitted or revoked on a missing value. The owner, principal, and tenant behind the activity checks are read
  from the write connection too, including a tenant the owner or principal eager-loads and a tenant kept on another
  connection.
- Refresh applies the same opt-in activation checks as sign-in and bearer requests: the reloaded owner, the resolved
  principal, and the tenant it acts within must each be active when they implement `CanBeActive`.
- A session belongs to one guard (its `guard` column, stamped by the session service). Refresh honours a token only for
  a session of the guard exchanging it, checked right after the lookup and before anything else is judged, so a token of
  one guard can never revoke, rotate, or even classify another guard's session; the bearer path refuses such a session
  as `session_guard_mismatch`, and sign-in pins treat it as missing. A session that records no guard belongs to none.
- Refresh holds every session to the guard's current application policy (`ApplicationPolicy` and `ApplicationAccess`,
  resolved from the container on each exchange): the method that started the session (`sign_in_method`) must still be
  one the guard allows, and `ApplicationAccess::mayUse()` must still let the principal use the application. The
  identifier admission (`admitIdentifier()`, with its verified-identifier requirement) is never asked on a refresh.
  Neither failure revokes: the session refreshes again once both allow it. A rotation's idle lifetime is the one the
  policy gives the guard; the grace window and leeway are always the guard's token service's, whatever lifetimes the
  policy returns.
- Refresh counts failures, not attempts: it cannot guess a secret (signed tokens, 256-bit rotation ids), so each failed
  exchange is counted against the token's session and the client's IP address by the bound `AttemptLimiter`, and
  successful ones are not. Once either count is full, the exchange stops before the session lookup.
- Refresh preserves principal continuity by carrying `principal` forward into both the new refresh token and the new
  access token.
- A refresh is accepted only for the principal its session records (`PrincipalReference::isRecordedOn()`), and in the
  active tenant it records (`OwnedSession::actsIn()`), on the current, the grace and the lost-rotation paths alike:
  after a switch of principal, the refresh token of the principal switched from fails with `session_principal_mismatch`
  and is not a replay, so the session is left alone, while the same token after the grace window is judged a replay as
  any rotated token is. The switch itself runs the same judgement (`RefreshJudgment::classify()`) with its own retry
  rule; see `principal-choice-and-switch.md`.
- After admission, every refresh asks the authentication policy of the session's active tenant
  (`Tenancy\TenantPolicyCheck`; never skipped on a recorded version): a session that must have been established through
  a connection it was not is revoked (`tenant_policy_changed`, `RefreshRotationStore::revokeAsLoaded()`, which applies
  only while the row is active with the loaded refresh digest, principal and tenant, so a session a switch moved
  meanwhile is never revoked for the tenant it left) and refused as `sso_required`, as is one whose first factor the
  tenant does not accept (`first_factor_not_accepted`); one that lacks a further factor returns to pending
  (`PendingTransitions::returnToPending()`, one compare-and-swap on the loaded refresh digest, principal, tenant, policy
  version, deadlines and `status = active`, recording the version answered), and the result is pending, with a pending
  credential and no pair; one that meets it rotates, the swap matching the loaded `tenant_policy_version` and writing
  the answered one when it differs, so a version the policy-change helper wrote in between makes the swap miss and the
  refresh be judged again. A lost revocation or return to pending is judged again as a lost rotation is, except that a
  grace retry gets no pair (`rotation_conflict`): the policy this exchange asked refused one. A pending session's
  refresh token is refused as `session_pending` before any digest is compared, so it is never taken for a replay.
- Once a session of this guard is found, the whole exchange runs in one transaction on the session's connection (a
  savepoint inside a caller's), opened by the session's issuance guard (`SessionRecords\IssuanceGuard`, an increment of
  `issuance_sequence`). The session is then read again with a lock (`RefreshRotationStore::reload()`) and only the row
  read there is judged; the exchange's `$now` is taken after it, and the classification, admission, tenant policy,
  rotation, grace reissue, lost-rotation reload, return to pending and replay revocation all follow inside it, the
  session's row held until it commits. A step-up, reauthentication, switch, revocation, return to pending or other
  refresh of the session that overlaps it therefore either committed first (and the exchange judges the row it left, the
  tenant policy's judgement and the pair both reading its proofs and provenance current: `SessionProofs`, a shared lock
  on MySQL and MariaDB, so a step-up or a voided proof committed before is judged as it stands, whatever the caller's
  transaction read first) or waits for it; under PostgreSQL's REPEATABLE READ a snapshot older than the other fails to
  serialise on the guard, which the package never retries. A grace retry writes no compare-and-swap, so it is the
  re-read that keeps one from handing out a pair for a session revoked, returned to pending or switched while the
  exchange waited on the guard. A guard that finds no row (deleted after the lookup) refuses as `session_unknown`.
  Events stay deferred until commit, and the attempt limiter stays outside the transaction.

## Success Path

- Parse the refresh JWT (which must carry this guard's `client_id`). Ask the limiter whether the token's `sid` (none for
  a token that does not parse) or the client's IP address has used up its failures; if so, stop with `rate_limited`.
- Extract `sid`, `jti`, and optional `principal`, and load the configured session model by primary key from the write
  connection (`SessionLookup::find()`).
- Refuse a session whose `guard` is not this guard (or is `null`) with `session_guard_mismatch`, writing nothing to it:
  the guard a session records never changes.
- Open the exchange's transaction, write the session's issuance guard (`session_unknown` when it finds no row), read
  the session again with a lock, and take `$now`. Everything below judges the row read there.
- Classify the session at `$now`, before any identity or principal is loaded and before any rotation id is compared:
  1. revoked: `session_revoked`;
  2. pending: `session_pending`;
  3. session ended (either deadline reached or missing): `session_expired`;
  4. no current digest: `refresh_key_missing`;
  5. the presented id matches the current digest: CURRENT;
  6. the presented id matches the previous digest, the rotation time is set, `$now` is before the rotation time plus
     `refresh_grace_seconds`, and the successor of the presented id matches the current digest: GRACE;
  7. anything else: a replay (`rotation_reuse`).
- Reload the session's owner through the guard's identity provider, confirm it is that exact owner (see
  `guard-bound-tokens.md`) and that it is active; resolve the principal (the `principal` one when the token carries it)
  and confirm it and its tenant are active.
- Ask the application policy `allowsMethod(guard, sign_in_method)` (a `null` method fails without asking) and
  `ApplicationAccess::mayUse(guard, principal)`.
- CURRENT: compute the successor and the new idle deadline (from `ApplicationPolicy::lifetimes(guard)`), issue
  the access token and a refresh token carrying the successor at `$now`, then run the compare-and-swap. When it affects
  the row, mirror the new state on the in-memory session and return the pair.
- GRACE: issue, at `$now`, a fresh access token and a refresh token whose `jti` is the current id (the successor of the
  presented one) and whose `exp` is the stored idle deadline (capped at the absolute deadline), and return them. Both
  holders of the replaced token now hold the current id: the next refresh by either rotates normally, and the other
  becomes a grace retry or, after the window, a replay.
- A grace retry is a successful refresh and fires the same events as a rotation (`Attempting`, `Refreshed`, `SignedIn`,
  `Validated` and the bind events). The last-use listener may still record the use, as on any authentication.

## Failure / Edge Cases

- Every failure below is returned by `exchange()` as an `AuthenticationFailed` (flow `refresh`), undispatched, after it
  is counted against the token's session and the client's IP address; the session service's `refresh()` then dispatches
  `Failed` and the `AuthenticationFailed`, and returns a failed `RefreshResult` with the reason.
- Once the session's or the IP address's count is full, the exchange fails with `rate_limited` before the lookup,
  carrying the seconds until the full count's window ends (`retryAfter`), and that failure is not counted itself, so a
  blocked client costs one read. `refresh()` dispatches `Failed` and `AuthenticationFailed` and returns `rate_limited`
  with the same `retryAfter`, never thrown (a throttled refresh is an outcome, see `outcomes.md`); the route answers it
  with a 429 and `Retry-After`, since a 401 would be wrong.
- `refresh()` takes an optional `$expectedSession` for a route scoped to one session (null accepts any). In
  `RefreshTokenExchange::exchangeOn()`, once the rotation id is classified (so a replay revokes as `rotation_reuse`, a
  grace retry matches its own session and the row's own states report themselves) and before the owner is hydrated, a
  session whose identifier does not match (`IdentifierCoercion::matches()`: `42` matches `'42'`, `'042'` does not) is
  refused as `session_mismatch`, an `AuthenticationFailed` of flow `refresh` naming the token's own session, counted
  like any other failure. Nothing is rotated or bound; the issuance guard still commits its sequence bump.
- A session of another guard, or of none, produces `session_guard_mismatch` without a write to the session, even for a
  token that would be a replay, and nothing is hydrated.
- A session whose `sign_in_method` the guard no longer allows, or which records none, produces `method_not_allowed`; a
  principal `ApplicationAccess` no longer lets use the application produces `principal_ineligible`. Neither writes to
  the session or revokes it.
- Missing or malformed claims produce `token_invalid`: a refresh token must carry the `refresh+jwt` header type and
  `iss`, `aud`, `client_id`, `sid`, `jti`, `iat` and `exp` (`principal` is optional). The token's own `exp` is checked
  by `parse()` (with leeway) before `$now` is taken; the row's deadlines are authoritative and apply without leeway.
- Unknown session ids produce `session_unknown`, and so does a `sid` that cannot be a key of the session model, which is
  rejected before the session lookup.
- Database errors are not a failure reason: they propagate to the caller as server errors on every query (lookup, swap,
  re-read, revocation), so an outage is never reported as an unknown session.
- Revoked sessions produce `session_revoked` without a write. Revocation is not refresh-only: the bearer path rejects an
  access token naming a revoked session as if the session were missing (see `fail-closed-pid-did.md`).
- An ended session produces `session_expired` without a write. Ending is not revocation: the row is left for pruning,
  and the bearer path rejects the session's access tokens too.
- A session with no current digest produces `refresh_key_missing` without a write: it holds no refresh credential, so a
  token for it cannot be classified as a replay, and the session is not revoked.
- A replay (an older id, the previous id after the window or with a grace window of 0, the previous id when the current
  digest is not its successor, or any id the session never held) revokes the session with reason `rotation_reuse` and
  dispatches `SessionRevoked`, the refresh's `Failed`, and `AuthenticationFailed` (`rotation_reuse`). With no
  transaction open on the session's connection they come in that order; inside one, `Failed` and `AuthenticationFailed`
  come first and `SessionRevoked` follows the commit (the transaction Laravel's testing traits wrap around each test is
  not counted, as it never commits). Nothing is hydrated. Every token of the session then fails: access tokens on the
  bearer path, refresh tokens with `session_revoked`.
- "Any id the session never held" covers every validly signed token for the row with an id it never held. A session is
  given a refresh credential outside a rotation only by the session service, when it creates the session: every sign-in
  creates one, and a session is never given a second credential. A client that proved it holds its previous
  session with that session's current refresh token has it revoked (`superseded`) in the same transaction as the new
  session, by one compare-and-swap that applies only while the row still holds the proven digest, owner, principal and
  guard and is not revoked. The previous session's tokens then fail as `session_revoked`, never as replays, so they
  cannot revoke the new session. A client that lost the sign-in response and retries with the old token proves nothing
  (its session is already revoked) and gets another session. A swap that misses (a parallel refresh rotated the session
  first) never retries: the sign-in is reconsidered without the session, so it starts a new session, revoking nothing,
  or is written pending when the additional-factor policy now asks for a factor. A refresh that loses to a
  committed replacement finds the session revoked.
- Only the immediately previous id is honoured: after `R0 -> R1 -> R2`, a delayed retry of `R0` is a replay even within
  the grace window of the first rotation, and revokes the session.
- When the swap affects no row, the row changed between the read and the write. The exchange holds the row from its
  issuance guard, so no other transaction can change it in between; only a write in the exchange's own transaction (a
  contract it asked that writes the session) can. The exchange re-reads it once from the writer with a locking read
  (`lockForUpdate()`, a no-op on SQLite) and classifies it again at the same `$now`:
  - GRACE (a rotation to this exchange's successor was written in between): the exchange returns the current
    credential as above, after confirming the fresh row still belongs to the hydrated identity (`identity_unknown`
    otherwise), still records the principal it admitted (`session_principal_mismatch`) and still acts in the active
    tenant it admitted (`session_tenant_mismatch`), since a switch written in between moved it to a context this
    exchange never judged; after a write for a session the tenant's policy found short, `rotation_conflict` instead of a
    pair;
  - a replay (for example with a grace window of 0): the session is revoked, `rotation_reuse`;
  - revoked, deleted, ended, returned to pending, or credential cleared meanwhile: `session_revoked`,
    `session_unknown`, `session_expired`, `session_pending`, or `refresh_key_missing`;
  - the presented id is still current, so other security state changed (a deadline moved): `rotation_conflict`, with
    no revocation and no second swap. That proves nothing about theft, so the session is not revoked, and a client retry
    is judged against the new state.
- Proven reuse has one revoking reason, `rotation_reuse`. The swap race is not a reuse signal; it resolves by
  reclassification, and the residual conflict that proves nothing gets the non-revoking `rotation_conflict`, because
  revoking for it would sign people out without cause.
- A revocation, return to pending or switch that commits while a refresh waits on the issuance guard is seen by the
  locking re-read after it, so a grace retry never returns a pair for a session that changed before the exchange held
  it; nothing can commit to the row after the guard until the exchange ends.
- Transactions: in autocommit or READ COMMITTED, a parallel refresh inside the window waits on the first's issuance
  guard and resolves to GRACE on the row it re-reads. Inside a caller's REPEATABLE READ transaction, MySQL's locking
  re-read sees the latest committed row and the outcome is the same; PostgreSQL raises a serialisation failure (SQLSTATE
  40001) on the issuance guard, the exchange's first write, which propagates as a server error for the caller to retry,
  with nothing revoked. A caller that rolls back a transaction on the session's connection around `refresh()` also rolls
  back a replay revocation, and `SessionRevoked` is then never dispatched; do not roll back around refresh.
- An exception while issuing the new pair propagates without an `AuthenticationFailed` event, rolling the exchange's
  transaction back with its issuance guard, so the session row is as it was and the client can retry with the same
  refresh token.
- After the swap, `refresh()` schedules `Refreshed` and `SignedIn` for the rotation's commit on the session's connection
  before it binds the new context (`Validated`, `Login` and the bind events), so a listener that throws on a bind event
  cannot withhold `Refreshed`. With no transaction open there they are dispatched at once, before the bind events;
  inside a caller's transaction both follow the commit, in that order, or are dropped on a rollback.
  Such an exception (on `Validated`, `Login`, `Authenticated`, `PrincipalAssigned`, `SessionAuthenticated`, including
  the package's own last-use write, or on `Refreshed` or `SignedIn`) still propagates after the presented token has been
  rotated and the new pair is lost. A retry with the presented token inside the grace window gets the current
  credential; after the window it is a replay and revokes the session. Listeners on these events should not throw, or
  should be queued.
- An inactive owner, principal, or tenant produces `identity_inactive`, `principal_inactive`, or `tenant_inactive`. A
  principal whose tenant key names a tenant that implements `CanBeActive` but cannot be loaded (deleted or
  soft-deleted) also produces `tenant_inactive`.
- An `UnresolvableIdentityException` from the principal resolver is a misconfiguration, not a failure reason: it
  propagates as a server error without an `AuthenticationFailed` event, and the stored digests are left as they were.
- Session times are stored as wall-clock times in the application timezone without an offset, as Laravel stores
  `datetime` columns, so the package expects `app.timezone` to be UTC (Laravel's default) or another zone without
  daylight saving. In a zone with daylight saving, both passes through the hour that repeats when the clocks go back
  store the same value. PHP reads that value as the first pass in some zones (New York) and as the second in others
  (London, Berlin, Sydney), and the second would make a first-pass deadline or rotation read late: a session would
  outlive its deadline, and a replay of the previous token up to an hour after a rotation would be a grace retry.
  `ActsAsSession` therefore reads every session time as the earliest instant its wall-clock time could be
  (`ReadsSessionAttributes::earliestInstantOf()`), so the ambiguity only ever moves a time earlier: a deadline stored in
  the second pass ends the session early by the length of the shift (when the idle lifetime is no longer than the shift,
  the refresh that sets it reads it back as already reached, so issuing the new pair throws `InvalidArgumentException`
  before anything is written), and a rotation stored there leaves no grace window (at most 300 seconds, less than any
  shift), so a retry of the previous token is a replay and revokes the session. Storing UTC whatever the application
  timezone would remove the ambiguity, but the application's own queries against these columns (Laravel binds a date in
  its own timezone) and any custom session model that keeps Laravel's `datetime` cast would then disagree with the
  stored values whenever the timezone's offset is not zero.
- Refresh does not rely on Eloquent observers. The swap and the revocation are query-builder updates that deliberately
  bypass them; consumers should hang side effects off `AuthenticationFailed`, `Refreshed`, and `SessionRevoked` instead.

## Implementation Anchors

- `src/Jwt/RefreshTokenExchange.php`: `exchange()` (the limiter check and the failure count), `exchangeClaims()` (the
  guard check), `exchangeOn()` (the classification and the expected session), `extractRefreshClaims()`,
  `hydrateRefreshContext()` (the recorded principal),
  `rotate()`, `afterLostRotation()`, `reissue()`, `fail()`, `revokeSession()`.
- `src/Jwt/RefreshJudgment.php`: `classify()` and `isGraceRetry()`, the verdict a refresh and a switch share.
- `src/Jwt/RefreshAdmission.php`: `admit()` (the owner reload, the principal, activity), `admitByPolicy()` (the
  application policy and `ApplicationAccess`).
- `src/Jwt/RefreshRotationStore.php`: `rotate()` (the compare-and-swap), `switchSession()` (the switch's
  compare-and-swap), `revoke()` (the guarded revocation), and `reload()` (the locking re-read on the writer).
- `src/Database/AfterCommit.php`: defers `SessionRevoked` to the commit of the session's own connection.
- `src/SessionRecords/SessionLookup.php`: `find()`, the session lookup on the writer.
- `src/Contracts/ApplicationPolicy.php`, `src/Contracts/ApplicationAccess.php` and `src/Contracts/AttemptLimiter.php`:
  the policy, the access and the limiter each exchange resolves from the container.
- `src/Jwt/RefreshTokenHasher.php`: `generate()`, `successor()`, `hash()`, and constant-time `verify()`.
- `src/SessionRecords/SessionDeadlines.php`: `hasEnded()` and `liveDeadlines()`.
- `src/Jwt/TokenLifetimes.php`: `idleDeadline()`, `accessExpiry()`, and `isWithinGrace()`; the factory resolves
  `refresh_grace_seconds` with the lifetimes in `src/Jwt/JwtTokenServiceFactory.php`.
- `src/Jwt/JwtTokenService.php`: `issueRefreshToken()` and `issueAccessToken()`, each with `$issuedAt`.
- `src/Jwt/Enums/RotationMatch.php`: the CURRENT and PREVIOUS verdicts.
- `src/Support/KeyShape.php` and `src/Contracts/ValidatesSessionKey.php`: the `sid` shape check run before the session
  lookup.
- `src/Database/WriteConnection.php`: pins the session and owner reads to the write connection (the principal and tenant
  reads are pinned by the resolver and by `ActivationPolicy`).
- `src/Admission/ActivationPolicy.php`: the opt-in identity, principal, and tenant activity checks.
- `src/Events/Enums/FailureReason.php` and `src/Events/Enums/RevocationReason.php`: failure and revocation
  taxonomies; `src/Events/AuthenticationFailed.php`, `src/Events/SessionRevoked.php`.
- `src/Sessions/SessionRefresh.php`: `refresh()` runs the live refresh exchange with the client it is given, `report()`
  schedules `Refreshed` and `SignedIn`, the binding's `loginVerified()` binds, and `refuse()` reports a refusal and
  returns it with its reason and wait; `src/Sessions/SessionService.php` builds the exchange on the guard's context and
  token service. `src/Sessions/RefreshResult.php`: the outcome.
- `src/SessionRecords/OwnedSession.php`: `refusal()`, which refuses a session of another guard on the bearer path
  (`session_guard_mismatch`) and for sign-in pins (`resolveSessionFromHint()` in
  `src/Guards/Concerns/VerifiesPinnedContext.php`).
- `src/Concerns/ReadsSessionAttributes.php`: `toSessionTimestamp()` and `earliestInstantOf()`, which read a session time
  in the repeated daylight saving hour as its first pass.

## Authoritative Tests

- `tests/Feature/Jwt/RefreshJudgmentTest.php` (every verdict, and the order the session's state is judged in)
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testARefreshAsAPrincipalTheSessionNoLongerRecordsIsRefused`, `testLostRotationFailsWithWhatTheRowNowSays`
- `tests/Feature/Sessions/SessionSwitchTest.php`
  `testTheOldRefreshTokenInsideTheGraceWindowFailsWithoutRevoking`,
  `testTheOldRefreshTokenAfterTheGraceWindowRevokesTheSession`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangeRotatesTheCurrentRotationIdToItsSuccessor`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testGraceRetryGetsTheCurrentCredentialWithoutWriting`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testReplayRevokesTheSession`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testOnlyTheImmediatelyPreviousRotationIdIsHonored`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testSessionWithoutARefreshCredentialIsRejectedWithoutRevoking`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testSessionLoadedWithoutItsPreviousDigestIsReportedNotRevoked`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testRevokingASessionIsIdempotent`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testAGraceRetryIsJudgedOnTheRowReadAfterTheGuard`, `testAGraceRetryAfterASwitchTheGuardWaitedForIsAReplay`,
  `testARotationCommittedBeforeTheGuardMakesTheExchangeAGraceRetry`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testLostRotationToAParallelRefreshIsAGraceRetry`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testLostRotationIsJudgedAtTheExchangesOwnTime`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testLostRotationWithGraceDisabledRevokesTheSession`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testLostRotationFailsWithWhatTheRowNowSays`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangeRejectsAnEndedSessionWithoutWriting`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangeLeavesTheRefreshTokenValidWhenIssuingFails`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangeUsesPidHintWhenRefreshTokenCarriesPrincipalId`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangeRejectsMalformedSessionIdWithoutQuerying`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testExchangePropagatesUnresolvableIdentityException`
- `tests/Feature/Jwt/RefreshTokenExchangeTest.php`
  `testABlockedExchangeIsRefusedBeforeTheLookup`, `testEveryFailureIsCountedAgainstTheSessionAndTheIpAddress`,
  `testASuccessfulExchangeIsNotCounted`, `testASessionOfAnotherGuardIsRefusedWithoutRevokingIt`,
  `testTheMethodThatStartedTheSessionMustStillBeAllowed`, `testTheAccessMustStillLetThePrincipalUseTheApplication`,
  `testARotationMovesTheIdleDeadlineByThePolicysLifetimes`
- `tests/Feature/Guards/JwtGuardTest.php`
  `testARateLimitedRefreshFiresFailedAndReturnsTheWait`
- `tests/Feature/Sessions/SessionRefreshTest.php`
  `testEveryRefusalIsReturnedWithItsReason`, `testARateLimitedRefreshIsReturnedWithItsWait`,
  `testTheRotationIsReportedBeforeTheBind`, `testTheReportAndTheBindWaitForTheCallersCommit`
- `tests/Integration/Http/RefreshCookieSessionLifecycleTest.php`
  `testARateLimitedRefreshIsAnsweredWithRetryAfter`
- `tests/Feature/Guards/VerifiesPinnedContextTest.php`
  `testPinnedSessionOfAnotherGuardFailsTheAttempt`
- `tests/Integration/Guards/RefreshApplicationIntegrationTest.php`
  `testASessionOfAnotherGuardIsNeitherRefreshedNorRevoked`, `testASessionOfAMethodNoLongerAllowedIsNotRefreshed`,
  `testASessionThatRecordsNoMethodIsNotRefreshed`, `testAPrincipalTheApplicationNoLongerAdmitsIsNotRefreshed`,
  `testARotationFollowsTheGuardsIdleLifetime`, `testAFailedRefreshIsCountedAgainstTheSessionAndTheIpAddress`,
  `testARateLimitedRefreshIsAnswered429WithRetryAfter`
- `tests/Feature/Jwt/RefreshRotationStoreTest.php`
  `testRotateRecordsTheRotationAndMirrorsIt`, `testRotateMissesAfterAChangeSinceTheSessionWasLoaded`,
  `testRevokeKeepsAnEarlierRevocation`, `testReloadReadsTheRowAsItNowIs`, `testWritesTouchOnlyTheSessionsOwnRow`,
  `testWritesAndReadsUseTheSessionsOwnConnection`
- `tests/Feature/Database/AfterCommitTest.php`
  `testWaitsForTheSessionConnectionsTransaction`, `testDropsWorkRolledBackWithANestedTransaction`,
  `testIgnoresTheTransactionWrappingATest`, `testIgnoresTransactionsOnOtherConnections`
- `tests/Feature/Guards/JwtGuardRefreshTest.php`
  `testRefreshRevokesTheSessionForARotationIdItDoesNotHold`
- `tests/Feature/Guards/JwtGuardRefreshTest.php`
  `testRefreshRevokesTheSessionWhenItsDigestIsReplacedBeforeTheSwap`
- `tests/Feature/Guards/JwtGuardRefreshTest.php`
  `testReplacedRefreshTokenIsHonoredInsideTheGraceWindowOnly`
- `tests/Feature/Guards/JwtGuardRefreshTest.php`
  `testRefreshReturnsNullWhenSessionHasBeenRevoked`
- `tests/Feature/Guards/JwtGuardRefreshResolutionTest.php`
  `testRefreshRotatesAndIssuesNewTokenPairOnSuccess`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testParallelRefreshesWithOneTokenBothGetTheCurrentCredential`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testParallelRefreshesWithGraceDisabledRevokeTheSession`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testReplayRevokesTheSessionAndEndsItsAccessTokens`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testLostResponseIsRecoverableInsideTheGraceWindowOnly`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testRevocationIsReportedOnlyAfterCommit`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testParallelRefreshInsideARepeatableReadTransaction`
- `tests/Integration/Guards/RefreshReplayIntegrationTest.php`
  `testRotationAndReplayTouchOnlyTheirOwnSession`
- `tests/Integration/Sessions/ConcurrentSwitchAndRevocationTest.php`
  `testAGraceRetryWaitingOnARevocationFollowsItsOutcome`,
  `testAGraceRetryInsideARepeatableReadTransactionIsJudgedAfterItsGuard`
- `tests/Integration/Jwt/RefreshTokenExchangeTest.php`
  `testAnExchangeReadsTheSessionsProofsCurrent`, `testAnExchangeOfASessionWithoutAFirstFactorFailsLoudly`;
  `tests/Integration/Sessions/SessionSwitchTest.php` `testASwitchReadsTheSessionsProofsCurrent`,
  `testASwitchOfASessionWithoutAFirstFactorFailsLoudly`
- `tests/Integration/Sessions/CurrentProofReadsTest.php`
  `testARefreshCountsAStepUpCommittedMeanwhile`, `testASwitchCountsAStepUpCommittedMeanwhile`,
  `testASwitchRetryCountsAStepUpCommittedMeanwhile`, `testARefreshCountsEvidenceAcceptedMeanwhile`
- `tests/Integration/Guards/SeparateSessionConnectionIntegrationTest.php`
  `testRefreshAndBearerUseTheSessionsOwnConnection`,
  `testReplayIsReportedAtOnceWhateverAnotherConnectionsTransactionDoes`,
  `testReplayInsideTheSessionConnectionsTransactionIsReportedOnItsCommit`,
  `testReplayRolledBackWithANestedTransactionIsNeverReported`
- `tests/Integration/Guards/ReplayUnderDatabaseTransactionsIntegrationTest.php`
  `testReplayOutsideTheApplicationsTransactionsIsReportedAtOnce`,
  `testReplayInsideTheApplicationsTransactionIsReportedWhenItCommits`
- `tests/Integration/Guards/SessionLifetimeIntegrationTest.php`
  `testRefreshMovesTheIdleDeadlineAndKeepsTheAbsoluteDeadline`
- `tests/Integration/Guards/SessionLifetimeIntegrationTest.php`
  `testRefreshNeverExtendsTheSessionPastItsAbsoluteDeadline`
- `tests/Integration/Guards/SessionLifetimeIntegrationTest.php`
  `testRefreshFailsFromTheSecondEitherDeadlineIsReached`
- `tests/Integration/Guards/SessionLifetimeIntegrationTest.php`
  `testRotationConflictsWhenADeadlineMovesBeforeItCommits`
- `tests/Integration/Guards/UncastRevokedSessionIntegrationTest.php`
  `testRefreshRejectsTheRevokedSessionWithSessionRevokedReason`
- `tests/Integration/Guards/JwtGuardRefreshPrincipalContinuityIntegrationTest.php`
  `testRefreshPreservesOriginalPrincipalTenantAndTypeWhenDefaultDiffers`
- `tests/Integration/Guards/JwtGuardIntegrationTest.php`
  `testRevokingSessionBlocksRefreshAndExistingAccessToken`
- `tests/Integration/Guards/JwtGuardResolutionFreshnessIntegrationTest.php`
  `testRefreshRejectsTokenWhenIdentityBecomesInactiveAfterIssuance`
- `tests/Integration/Guards/JwtGuardResolutionFreshnessIntegrationTest.php`
  `testRefreshRejectsTokenWhenSessionIsDeletedAfterIssuance`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testRefreshReadsSessionAndIdentityFromTheWriteConnection`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testRefreshRejectsSessionWhoseRevocationIsRecordedOnThePrimaryWhileTheReplicaLags`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testRefreshRejectsSessionWhoseEndIsRecordedOnThePrimaryWhileTheReplicaLags`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testRotationCapsTheIssuedPairAtTheSessionEndRecordedOnThePrimary`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testGraceRetryCapsTheIssuedPairAtTheSessionEndRecordedOnThePrimary`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testGraceRetryIsJudgedFromThePrimaryWhileTheReplicaLags`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testReplayIsJudgedFromThePrimaryWhileTheReplicaLags`
- `tests/Integration/Guards/JwtGuardWriteConnectionIntegrationTest.php`
  `testLostRotationIsJudgedFromThePrimaryWhileTheReplicaLags`
- `tests/Integration/Guards/JwtGuardDatabaseFailureIntegrationTest.php`
  `testRefreshPropagatesAConnectionFailureDuringSessionLookup`
- `tests/Integration/Guards/TenantActivityIntegrationTest.php`
  `testRefreshRejectsMemberOfInactiveTenantWithTenantInactiveReason`
- `tests/Integration/Guards/TenantActivityIntegrationTest.php`
  `testRefreshRejectsMemberOfSoftDeletedTenantWithTenantInactiveReason`
- `tests/Unit/Jwt/RefreshTokenHasherTest.php`
  `testSuccessorIsADeterministicRotationIdOfTheSameShape`, `testSuccessorIsTheLabeledHmacOfTheRotationId`,
  `testSuccessorChainsDoNotRepeat`
- `tests/Unit/Jwt/TokenLifetimesTest.php`
  `testGraceWindowEndsAtItsLastSecond`, `testZeroGraceWindowNeverApplies`
- `tests/Unit/Traits/ActsAsSessionTest.php`
  `testTimestampGetterReadsARepeatedHourTimeAsItsEarlierInstant`
- `tests/Integration/Guards/RepeatedHourStorageIntegrationTest.php`
  `testTimesInTheRepeatedHourReadBackAsTheFirstPass`,
  `testWithDaylightSavingAReplayAfterARotationInTheFirstPassIsNotAGraceRetry`,
  `testWithUtcARotationAtTheEndOfTheRepeatedHourKeepsItsGraceWindow`,
  `testWithDaylightSavingARotationInTheSecondPassLeavesNoGraceWindow`,
  `testWithDaylightSavingARefreshSettingAnIdleDeadlineInTheSecondPassFailsWithoutWriting`,
  `testWithDaylightSavingADeadlineInTheSecondPassEndsTheSessionEarly`
- `tests/Integration/Sessions/SignInPolicyEndToEndTest.php` (the shipped policy and limiter)
  `testAReboundAccessRefusesThePrincipalOnSignInAndRefresh`,
  `testRefreshesRefusedForTheirFailuresAreAnswered429ThroughTheRoute`
- `tests/Performance/RefreshTokenExchangeQueryBudgetTest.php` (every refresh reads its limits once; a failure counts
  itself)
  `testRefreshSuccessUsesFiveReadsAndTwoWrites`, `testGraceRetryUsesFiveReadsAndWritesOnlyTheIssuanceGuard`,
  `testLostRotationResolvedAsAGraceRetryUsesSevenReadsAndTwoWrites`,
  `testReplayRevocationReadsTheSessionAndRevokesItInOneWrite`, `testMissingRefreshCredentialStopsAtTheSessionLookup`,
  `testEndedSessionRefreshFailureStopsAtTheSessionLookup`, `testMalformedSessionIdRefreshFailureSkipsTheSessionLookup`,
  `testGraceAndReplayCostNoMoreThanARotation`

## Change Triggers

Update this note when any of the following change:

- the digest algorithm, the decision to store digests rather than plaintext rotation ids, or how `successor()` derives
  the next rotation id
- the compare-and-swap predicate or the columns a rotation writes
- whether the new pair is still issued before the swap commits
- the grace window: its anchor, its default, what a retry receives, or whether more than the immediately previous id is
  honoured
- how a lost swap is resolved, or whether an exchange can ever run a second swap
- the meanings of `rotation_reuse`, `rotation_conflict`, `refresh_key_missing`, `session_expired`, `session_revoked`, or
  `session_unknown`, or which of them revokes the session
- whether replay revokes one session row or a broader credential family, or whether revocation marks or deletes the row
- whether code other than the session service's session creation can give a session a refresh credential, or what
  proves a session
- when `SessionRevoked` is dispatched
- whether a rotation can move the absolute deadline, or how the idle deadline and token expiries are derived
- whether database errors still propagate instead of mapping to a failure reason
- whether refresh still preserves `principal` across the new pair
- whether refresh ever starts consulting shared cross-request caches
- whether refresh still reads the session and its owner from the write connection
- how session times are stored or read (wall-clock times in the application timezone, to the whole second, with the
  repeated daylight saving hour read as its first pass)
- which activity checks refresh applies, or whether an `UnresolvableIdentityException` still propagates
- whether refresh and the bearer path still bind a session to its guard, or what a session without a guard means
- which application policy checks refresh applies (method, admission, the guard's lifetimes), or whether any of them
  revokes
- what refresh counts against its limits, when it consults them, or how a rate-limited refresh is answered
- whether the package opens its own transaction around a refresh
