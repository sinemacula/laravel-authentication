<?php

declare(strict_types = 1);

namespace Tests\Integration\Jwt;

use Carbon\CarbonImmutable;
use Firebase\JWT\JWT;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authentication\Contracts\AdditionalFactorPolicy;
use SineMacula\Laravel\Authentication\Contracts\RequirementCheck;
use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Contracts\TenantAccess;
use SineMacula\Laravel\Authentication\Contracts\TenantAuthenticationPolicy;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Events\Enums\RevocationReason;
use SineMacula\Laravel\Authentication\Events\SessionReturnedToPending;
use SineMacula\Laravel\Authentication\Events\SessionRevoked;
use SineMacula\Laravel\Authentication\Http\PresentedRefreshToken;
use SineMacula\Laravel\Authentication\Jwt\Enums\Claims;
use SineMacula\Laravel\Authentication\Jwt\RefreshTokenExchange;
use SineMacula\Laravel\Authentication\Jwt\RefreshTokenHasher;
use SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind;
use SineMacula\Laravel\Authentication\Proofs\Evaluation;
use SineMacula\Laravel\Authentication\Requirements\Requirement;
use SineMacula\Laravel\Authentication\Requirements\RequirementPart;
use SineMacula\Laravel\Authentication\Sessions\PendingTransitions;
use SineMacula\Laravel\Authentication\Sessions\RefreshResult;
use SineMacula\Laravel\Authentication\Sessions\SignedInSession;
use SineMacula\Laravel\Authentication\Sessions\SwitchResult;
use SineMacula\Laravel\Authentication\Sessions\SwitchTarget;
use SineMacula\Laravel\Authentication\Support\IdentifierCoercion;
use SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext;
use SineMacula\Laravel\Authentication\Tenancy\TenantRequirement;
use SineMacula\Laravel\Authentication\Tenancy\TenantSelection;
use Tests\Concerns\InteractsWithProofs;
use Tests\Concerns\InteractsWithSessions;
use Tests\Concerns\MarksSharedLocks;
use Tests\Fixtures\Factors\AlwaysRequireAdditionalFactor;
use Tests\Fixtures\Tenancy\DescendantTenants;
use Tests\Fixtures\Tenancy\ProofJudgingRequirementCheck;
use Tests\Fixtures\Tenancy\ScriptedTenantAuthenticationPolicy;
use Tests\Integration\Fixtures\ActivatableTenant;
use Tests\TestCase;

/**
 * Integration tests of a refresh held to its tenant's policy, and of its
 * compare-and-swaps losing to another write. The row lock keeps other requests
 * out, so each competing write runs inside the refresh's own transaction.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RefreshTokenExchange::class)]
#[CoversClass(PendingTransitions::class)]
final class RefreshTokenExchangeTest extends TestCase
{
    use InteractsWithProofs, InteractsWithSessions, MarksSharedLocks;

    /** @var string Guard over `ActivatableTenantMember`. */
    private const string GUARD = 'members';

    /** @var string Guard over `ActivatableTenantMember` whose sessions end three minutes after they start. */
    private const string CAPPED = 'capped';

    /** @var \Carbon\CarbonImmutable Frozen clock reference. */
    private CarbonImmutable $now;

    /** @var array<string, \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement> What each tenant's policy requires now, by tenant identifier. */
    private array $requirements = [];

    /**
     * Freeze the clocks, create the tables, and bind a policy that answers with
     * what the test says each tenant requires now.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->freezeAt(CarbonImmutable::createStrict(2026, 4, 6, 12, 0, 0));

        $this->createSessionTables();

        $policy = new ScriptedTenantAuthenticationPolicy;

        $policy->answer = fn (TenantPolicyContext $context): TenantRequirement => $this->requirements[self::keyOf($context->tenant)] ?? new TenantRequirement;

        app()->instance(TenantAuthenticationPolicy::class, $policy);
    }

    /**
     * Release the clocks and drop the tables.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        $this->dropSessionTables();

        Carbon::setTestNow();
        CarbonImmutable::setTestNow();

        JWT::$timestamp = null;

        parent::tearDown();
    }

    /**
     * A grace retry that falls short of a factor returns the session to
     * pending.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGraceRetryThatFallsShortOfAFactorReturnsTheSessionToPending(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        self::assertTrue($this->refresh(self::bodyRefreshToken($session->tokens))->isRefreshed());

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        $this->recordEvents([SessionReturnedToPending::class]);

        $retried = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertTrue($retried->isPending());
        self::assertNull($retried->session);
        self::assertCount(1, $this->recorded);
        self::assertSame('pending', DB::table('authentication_sessions')->value('status'));
    }

    /**
     * A grace retry whose tenant now requires another connection revokes the
     * session.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGraceRetryThatNeedsAnotherConnectionRevokesTheSession(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        self::assertTrue($this->refresh(self::bodyRefreshToken($session->tokens))->isRefreshed());

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', connections: ['conn-a']);

        self::assertSame(FailureReason::SSO_REQUIRED, $this->refresh(self::bodyRefreshToken($session->tokens))->reason);
        self::assertSame(RevocationReason::TENANT_POLICY_CHANGED->value, DB::table('authentication_sessions')->value('revoked_reason'));
    }

    /**
     * A refresh whose tenant no longer accepts the session's first factor
     * revokes the session.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARefreshWhoseFirstFactorIsNoLongerAcceptedRevokesTheSession(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', acceptsFirstFactor: false);

        self::assertSame(FailureReason::FIRST_FACTOR_NOT_ACCEPTED, $this->refresh(self::bodyRefreshToken($session->tokens))->reason);
        self::assertSame(RevocationReason::TENANT_POLICY_CHANGED->value, DB::table('authentication_sessions')->value('revoked_reason'));
    }

    /**
     * A rotation losing to a switch of the tenant is refused as
     * `session_tenant_mismatch`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARefreshLosingToASwitchOfTheTenantIsRefused(): void
    {
        [, , $tenant] = $this->seedMember();

        $descendant = $this->below($tenant);
        $session    = $this->signIn();

        $this->advance(5);

        $switched = null;

        $this->beforeTheUpdate('previous_refresh_key', function () use ($session, $descendant, &$switched): void {
            $switched = $this->switchTenant(self::bodyRefreshToken($session->tokens), $descendant);
        });

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertInstanceOf(SwitchResult::class, $switched);
        self::assertTrue($switched->isSwitched());
        self::assertSame(FailureReason::SESSION_TENANT_MISMATCH, $refused->reason);

        $row = DB::table('authentication_sessions')->sole();

        self::assertSame(self::keyOf($descendant), $row->tenant_id);
        self::assertNull($row->revoked_at);
    }

    /**
     * A return to pending losing to a switch of the tenant is refused.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReturnToPendingLosingToASwitchOfTheTenantIsRefused(): void
    {
        [, , $tenant] = $this->seedMember();

        $descendant = $this->below($tenant);
        $session    = $this->signIn();

        $this->advance(5);

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        $this->beforeTheUpdate('pending_key', function () use ($session, $descendant): void {
            self::assertTrue($this->switchTenant(self::bodyRefreshToken($session->tokens), $descendant)->isSwitched());
        });

        $this->recordEvents([SessionReturnedToPending::class]);

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertSame(FailureReason::SESSION_TENANT_MISMATCH, $refused->reason);
        self::assertSame([], $this->recordedClasses());

        $row = DB::table('authentication_sessions')->sole();

        self::assertSame('active', $row->status);
        self::assertSame(self::keyOf($descendant), $row->tenant_id);
    }

    /**
     * A return to pending losing to a rotation is refused as
     * `rotation_conflict`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReturnToPendingLosingToARotationIsAConflict(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        $key = self::keyOf($tenant);

        $this->requirements[$key] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        $rotated = null;

        $this->beforeTheUpdate('pending_key', function () use ($session, $key, &$rotated): void {

            $requirement = $this->requirements[$key];

            unset($this->requirements[$key]);

            $rotated = $this->refresh(self::bodyRefreshToken($session->tokens))->session;

            $this->requirements[$key] = $requirement;
        });

        $this->recordEvents([SessionReturnedToPending::class]);

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertInstanceOf(SignedInSession::class, $rotated);
        self::assertSame(FailureReason::ROTATION_CONFLICT, $refused->reason);
        self::assertNull($refused->session);
        self::assertSame([], $this->recordedClasses());

        $row      = DB::table('authentication_sessions')->sole();
        $rotation = self::rotationOf(self::bodyRefreshToken($rotated->tokens));

        self::assertIsString($rotation);
        self::assertSame('active', $row->status);
        self::assertSame(RefreshTokenHasher::hash($rotation), $row->refresh_key);

        self::assertTrue($this->refresh(self::bodyRefreshToken($session->tokens))->isPending());
    }

    /**
     * A revocation losing to a switch of the tenant leaves the session alone.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevocationLosingToASwitchOfTheTenantLeavesTheSessionAlone(): void
    {
        [, , $tenant] = $this->seedMember();

        $descendant = $this->below($tenant);
        $session    = $this->signIn();

        $this->advance(5);

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', connections: ['conn-a']);

        $switched = null;

        $this->beforeTheUpdate('revoked_reason', function () use ($session, $descendant, &$switched): void {
            $switched = $this->switchTenant(self::bodyRefreshToken($session->tokens), $descendant);
        });

        $this->recordEvents([SessionRevoked::class]);

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertInstanceOf(SwitchResult::class, $switched);
        self::assertTrue($switched->isSwitched());
        self::assertSame(FailureReason::SESSION_TENANT_MISMATCH, $refused->reason);
        self::assertSame([], $this->recordedClasses());

        $row = DB::table('authentication_sessions')->sole();

        self::assertSame('active', $row->status);
        self::assertSame(self::keyOf($descendant), $row->tenant_id);
        self::assertNull($row->revoked_at);
        self::assertNotNull($row->refresh_key);
    }

    /**
     * A revocation losing to a rotation in the same tenant is a conflict.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevocationLosingToARotationIsAConflict(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        $key = self::keyOf($tenant);

        $this->requirements[$key] = new TenantRequirement('v2', connections: ['conn-a']);

        $rotated = null;

        $this->beforeTheUpdate('revoked_reason', function () use ($session, $key, &$rotated): void {

            $requirement = $this->requirements[$key];

            unset($this->requirements[$key]);

            $rotated = $this->refresh(self::bodyRefreshToken($session->tokens))->session;

            $this->requirements[$key] = $requirement;
        });

        $this->recordEvents([SessionRevoked::class]);

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens));

        self::assertInstanceOf(SignedInSession::class, $rotated);
        self::assertSame(FailureReason::ROTATION_CONFLICT, $refused->reason);
        self::assertNull($refused->session);
        self::assertSame([], $this->recordedClasses());

        $row      = DB::table('authentication_sessions')->sole();
        $rotation = self::rotationOf(self::bodyRefreshToken($rotated->tokens));

        self::assertIsString($rotation);
        self::assertSame('active', $row->status);
        self::assertNull($row->revoked_at);
        self::assertSame(RefreshTokenHasher::hash($rotation), $row->refresh_key);
    }

    /**
     * A return to pending losing to a revocation fails as `session_revoked`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReturnToPendingLosingToARevocationFails(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->advance(5);

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        $this->beforeTheUpdate('pending_key', function (): void {
            DB::table('authentication_sessions')->update(['revoked_at' => $this->now, 'revoked_reason' => RevocationReason::REVOKED->value]);
        });

        $this->recordEvents([SessionReturnedToPending::class]);

        self::assertSame(FailureReason::SESSION_REVOKED, $this->refresh(self::bodyRefreshToken($session->tokens))->reason);
        self::assertSame([], $this->recordedClasses());

        $row = DB::table('authentication_sessions')->sole();

        self::assertSame('active', $row->status);
        self::assertSame(RevocationReason::REVOKED->value, $row->revoked_reason);
    }

    /**
     * A rotation losing to a return to pending with equal deadlines is told
     * apart by status.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARotationLosingToAReturnWithEqualDeadlinesIsToldApartByItsStatus(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn(self::CAPPED);
        $loaded  = DB::table('authentication_sessions')->sole();

        $this->advance(5);

        $key = self::keyOf($tenant);

        $this->beforeTheUpdate('previous_refresh_key', function () use ($session, $key): void {

            $this->requirements[$key] = new TenantRequirement('v2', new Requirement(new RequirementPart));

            self::assertTrue($this->refresh(self::bodyRefreshToken($session->tokens), self::CAPPED)->isPending());
        });

        $refused = $this->refresh(self::bodyRefreshToken($session->tokens), self::CAPPED);

        $row = DB::table('authentication_sessions')->sole();

        self::assertSame($loaded->absolute_expires_at, $loaded->idle_expires_at);
        self::assertSame($loaded->idle_expires_at, $row->idle_expires_at);
        self::assertSame(FailureReason::SESSION_PENDING, $refused->reason);
        self::assertSame('pending', $row->status);
        self::assertSame($loaded->refresh_key, $row->refresh_key);
        self::assertNull($row->revoked_at);
    }

    /**
     * A superseded refresh token presented after it expires is invalid and
     * leaves the session as it was.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnExpiredSupersededTokenIsInvalidAndRevokesNothing(): void
    {
        $this->seedMember();

        $session = $this->signIn();
        $first   = self::bodyRefreshToken($session->tokens);

        $this->advance(60 * 60 * 24 * 29);

        $second = $this->refresh($first)->session;

        self::assertNotNull($second);
        self::assertTrue($this->refresh(self::bodyRefreshToken($second->tokens))->isRefreshed());

        $this->advance(60 * 60 * 24 * 2);

        $before = DB::table('authentication_sessions')->sole();

        $this->recordEvents([SessionRevoked::class]);

        self::assertSame(FailureReason::TOKEN_INVALID, $this->refresh($first)->reason);
        self::assertSame([], $this->recordedClasses());

        $after = DB::table('authentication_sessions')->sole();

        self::assertEquals($before, $after);
        self::assertNull($after->revoked_at);
    }

    /**
     * An exchange reads the session's proofs under a shared lock where the
     * engine takes one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnExchangeReadsTheSessionsProofsCurrent(): void
    {
        [, , $tenant] = $this->seedMember();

        app()->instance(RequirementCheck::class, new ProofJudgingRequirementCheck);

        $session = $this->signIn();

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        self::recordProof($session->record, ProofKind::ADDITIONAL_FACTOR, $this->now, ['otp'], new Evaluation(true, false));
        self::markSharedLocks();

        $locked    = self::takesSharedLocks();
        $refreshed = null;

        $rotation = self::proofReadLocks(function () use ($session, &$refreshed): void {
            $refreshed = $this->refresh((string) $session->tokens->refreshToken?->reveal());
        });

        self::assertInstanceOf(RefreshResult::class, $refreshed);
        self::assertTrue($refreshed->isRefreshed());
        self::assertSame([$locked, $locked, $locked], $rotation);

        DB::table('authentication_proofs')->where('kind', ProofKind::ADDITIONAL_FACTOR->value)->update(['voided_at' => $this->now]);

        app()->instance(AdditionalFactorPolicy::class, new AlwaysRequireAdditionalFactor);

        $returned = null;

        $shortfall = self::proofReadLocks(function () use ($refreshed, &$returned): void {
            $returned = $this->refresh((string) $refreshed->session?->tokens->refreshToken?->reveal());
        });

        self::assertInstanceOf(RefreshResult::class, $returned);
        self::assertTrue($returned->isPending());
        self::assertSame([$locked, $locked, $locked], $shortfall);
    }

    /**
     * An exchange of a session without a first factor fails and issues nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnExchangeOfASessionWithoutAFirstFactorFailsLoudly(): void
    {
        [, , $tenant] = $this->seedMember();

        $session = $this->signIn();

        $this->requirements[self::keyOf($tenant)] = new TenantRequirement('v2', new Requirement(new RequirementPart));

        DB::table('authentication_proofs')->delete();

        self::markSharedLocks();

        $locked = self::takesSharedLocks();
        $failed = null;

        $reads = self::proofReadLocks(function () use ($session, &$failed): void {
            try {
                $this->refresh((string) $session->tokens->refreshToken?->reveal());
            } catch (\LogicException $exception) {
                $failed = $exception->getMessage();
            }
        });

        self::assertSame('A session the package wrote always records the proof of its first factor.', $failed);
        self::assertSame([$locked, $locked, $locked], $reads);
        self::assertSame('active', DB::table('authentication_sessions')->value('status'));
    }

    /**
     * Register the session guards.
     *
     * @param  mixed  $app
     * @return void
     */
    #[\Override]
    protected function defineEnvironment(mixed $app): void
    {
        parent::defineEnvironment($app);

        assert($app instanceof Application);

        $config = $app->make(ConfigRepository::class);

        self::configureSessionGuards($config);

        $config->set('auth.guards.' . self::CAPPED, [
            'driver'      => 'jwt',
            'provider'    => 'members',
            'application' => ['methods' => ['password']],
            'jwt'         => ['refresh_absolute_ttl_minutes' => 3],
        ]);
    }

    /**
     * Sign the seeded member in on the guard as its membership, in its own
     * tenant.
     *
     * @param  string  $guard
     * @return \SineMacula\Laravel\Authentication\Sessions\SignedInSession
     *
     * @throws \Throwable
     */
    private function signIn(string $guard = self::GUARD): SignedInSession
    {
        $session = $this->sessions($guard)->signIn('password', self::credentials('member@example.test'), self::requestContext())->session;

        self::assertNotNull($session);

        return $session;
    }

    /**
     * Refresh with the refresh token on the guard, resolved afresh.
     *
     * @param  string  $refreshToken
     * @param  string  $guard
     * @return \SineMacula\Laravel\Authentication\Sessions\RefreshResult
     *
     * @throws \Throwable
     */
    private function refresh(#[\SensitiveParameter] string $refreshToken, string $guard = self::GUARD): RefreshResult
    {
        return self::sessionsOf($this->freshGuard($guard))->refresh(PresentedRefreshToken::fromBody($refreshToken), self::requestClient());
    }

    /**
     * Switch the session the refresh token proves to the tenant, keeping its
     * principal, on a guard resolved afresh.
     *
     * @param  string  $refreshToken
     * @param  \Tests\Integration\Fixtures\ActivatableTenant  $tenant
     * @return \SineMacula\Laravel\Authentication\Sessions\SwitchResult
     *
     * @throws \Throwable
     */
    private function switchTenant(#[\SensitiveParameter] string $refreshToken, ActivatableTenant $tenant): SwitchResult
    {
        return self::sessionsOf($this->freshGuard(self::GUARD))->switchTo(
            PresentedRefreshToken::fromBody($refreshToken),
            SwitchTarget::tenant(TenantSelection::of(self::modelKey($tenant))),
            self::requestClient(),
        );
    }

    /**
     * Create an active tenant below the one given, and bind a tree that lets
     * the tenant's principals act in it.
     *
     * @param  \Tests\Integration\Fixtures\ActivatableTenant  $tenant
     * @return \Tests\Integration\Fixtures\ActivatableTenant
     */
    private function below(ActivatableTenant $tenant): ActivatableTenant
    {
        $descendant = ActivatableTenant::query()->create(['name' => 'Descendant', 'is_active' => true]);
        $tree       = (new DescendantTenants)->place(self::modelKey($descendant), self::modelKey($tenant));

        app()->instance(TenantAccess::class, $tree);
        app()->instance(TenantResolver::class, $tree);

        return $descendant;
    }

    /**
     * Run the callback once, inside the refresh's transaction, just before the
     * next update of a session that names the column.
     *
     * @param  string  $column
     * @param  \Closure(): void  $callback
     * @return void
     */
    private function beforeTheUpdate(string $column, \Closure $callback): void
    {
        $done = false;

        DB::connection()->beforeExecuting(static function (string $query) use ($column, $callback, &$done): void {

            $statement = strtolower($query);

            if ($done || !str_starts_with($statement, 'update') || !str_contains($statement, $column)) {
                return;
            }

            $done = true;

            $callback();
        });
    }

    /**
     * The rotation id a refresh token carries.
     *
     * @param  string  $refreshToken
     * @return mixed
     */
    private static function rotationOf(#[\SensitiveParameter] string $refreshToken): mixed
    {
        $claims = json_decode(JWT::urlsafeB64Decode(explode('.', $refreshToken)[1]), true);

        self::assertIsArray($claims);

        return $claims[Claims::JWT_ID->value] ?? null;
    }

    /**
     * The tenant's identifier, as a session records it.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Tenant  $tenant
     * @return string
     */
    private static function keyOf(Tenant $tenant): string
    {
        return IdentifierCoercion::stringify($tenant->getTenantIdentifier()) ?? '';
    }

    /**
     * Move the clocks the given number of seconds on.
     *
     * @param  int  $seconds
     * @return void
     */
    private function advance(int $seconds): void
    {
        $this->freezeAt($this->now->addSeconds($seconds));
    }

    /**
     * Freeze every clock at the time.
     *
     * @param  \Carbon\CarbonImmutable  $time
     * @return void
     */
    private function freezeAt(CarbonImmutable $time): void
    {
        $this->now = $time;

        Carbon::setTestNow($time);
        CarbonImmutable::setTestNow($time);

        JWT::$timestamp = $time->getTimestamp();
    }
}
