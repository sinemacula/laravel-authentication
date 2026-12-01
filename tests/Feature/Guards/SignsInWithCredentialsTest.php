<?php

declare(strict_types = 1);

namespace Tests\Feature\Guards;

use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversTrait;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\Contracts\RequirementCheck;
use SineMacula\Laravel\Authentication\Contracts\TenantAuthenticationPolicy;
use SineMacula\Laravel\Authentication\Events\AuthenticationFailed;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Guards\Concerns\SignsInWithCredentials;
use SineMacula\Laravel\Authentication\Requirements\Requirement;
use SineMacula\Laravel\Authentication\Requirements\RequirementPart;
use SineMacula\Laravel\Authentication\Tenancy\TenantRequirement;
use Tests\Concerns\InteractsWithSessions;
use Tests\Fixtures\Tenancy\ProofJudgingRequirementCheck;
use Tests\Fixtures\Tenancy\ScriptedTenantAuthenticationPolicy;
use Tests\TestCase;

/**
 * Feature tests for `attempt()` held to the authentication policy of the
 * principal's tenant.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversTrait(SignsInWithCredentials::class)]
final class SignsInWithCredentialsTest extends TestCase
{
    use InteractsWithSessions;

    /**
     * Create the tables and bind the proof-judging check.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->createSessionTables();

        app()->instance(RequirementCheck::class, new ProofJudgingRequirementCheck);
    }

    /**
     * Drop the tables.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        $this->dropSessionTables();

        parent::tearDown();
    }

    /**
     * Rows of `[requirement the tenant answers, refusal]`.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement, 1: ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason}>
     */
    public static function provideTenantRequirements(): iterable
    {
        yield 'nothing' => [new TenantRequirement, null];
        yield 'a connection' => [new TenantRequirement(connections: ['conn-a']), FailureReason::SSO_REQUIRED];
        yield 'another first factor' => [new TenantRequirement(acceptsFirstFactor: false), FailureReason::FIRST_FACTOR_NOT_ACCEPTED];
        yield 'a further factor' => [new TenantRequirement(factor: new Requirement(new RequirementPart)), FailureReason::ADDITIONAL_FACTOR_REQUIRED];
    }

    /**
     * An attempt is refused for what the tenant requires of it, writing no
     * session.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement  $requirement
     * @param  ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason  $refusal
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideTenantRequirements')]
    public function testAnAttemptIsRefusedForWhatTheTenantRequires(TenantRequirement $requirement, ?FailureReason $refusal): void
    {
        $this->seedMember();

        app()->instance(TenantAuthenticationPolicy::class, new ScriptedTenantAuthenticationPolicy($requirement));

        $this->recordEvents([AuthenticationFailed::class]);

        $attempted = Auth::guard('members')->attempt(self::credentials('member@example.test'));
        $reasons   = array_map(static fn (AuthenticationFailed $failed): FailureReason => $failed->reason, $this->recordedAs(AuthenticationFailed::class));

        self::assertSame($refusal === null, $attempted);
        self::assertSame($refusal === null ? [] : [$refusal], $reasons);
        self::assertSame(0, DB::table('authentication_sessions')->count());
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

        self::configureSessionGuards($app->make(ConfigRepository::class));
    }
}
