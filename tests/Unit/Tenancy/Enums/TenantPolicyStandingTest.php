<?php

declare(strict_types = 1);

namespace Tests\Unit\Tenancy\Enums;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Tenancy\Enums\TenantPolicyStanding;

/**
 * Unit tests for how a session stands against its tenant's authentication
 * policy.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(TenantPolicyStanding::class)]
final class TenantPolicyStandingTest extends TestCase
{
    /**
     * Rows of `[standing, refusal]`.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Tenancy\Enums\TenantPolicyStanding, 1: ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason}>
     */
    public static function provideRefusals(): iterable
    {
        yield 'met' => [TenantPolicyStanding::MET, null];
        yield 'a factor required' => [TenantPolicyStanding::FACTOR_REQUIRED, null];
        yield 'a connection required' => [TenantPolicyStanding::SSO_REQUIRED, FailureReason::SSO_REQUIRED];
        yield 'a first factor not accepted' => [TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED, FailureReason::FIRST_FACTOR_NOT_ACCEPTED];
    }

    /**
     * Only a standing a fresh sign-in alone can meet is refused outright.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\Enums\TenantPolicyStanding  $standing
     * @param  ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason  $refusal
     * @return void
     */
    #[DataProvider('provideRefusals')]
    public function testOnlyAStandingNeedingAFreshSignInIsRefused(TenantPolicyStanding $standing, ?FailureReason $refusal): void
    {
        self::assertSame($refusal, $standing->refusal());
    }
}
