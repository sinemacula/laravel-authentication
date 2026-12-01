<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Tenancy\Enums;

use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;

/**
 * How a session stands against its tenant's authentication policy.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
enum TenantPolicyStanding: string
{
    // The session meets the policy
    case MET = 'met';

    // The session lacks the further factor the policy requires
    case FACTOR_REQUIRED = 'factor_required';

    // The session was not established through a connection the policy names
    case SSO_REQUIRED = 'sso_required';

    // The policy does not accept the first factor the session was established
    // with
    case FIRST_FACTOR_NOT_ACCEPTED = 'first_factor_not_accepted';

    /**
     * Why a session or sign-in in this standing is refused outright, since only
     * a fresh sign-in can meet the policy; `null` when it meets the policy or a
     * further factor would.
     *
     * @return ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason
     */
    public function refusal(): ?FailureReason
    {
        return match ($this) {
            self::SSO_REQUIRED              => FailureReason::SSO_REQUIRED,
            self::FIRST_FACTOR_NOT_ACCEPTED => FailureReason::FIRST_FACTOR_NOT_ACCEPTED,
            default                         => null,
        };
    }
}
