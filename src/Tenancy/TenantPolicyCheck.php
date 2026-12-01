<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Tenancy;

use Carbon\CarbonImmutable;
use Illuminate\Container\Container;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authentication\Admission\Admitted;
use SineMacula\Laravel\Authentication\Contracts\EloquentSession;
use SineMacula\Laravel\Authentication\Contracts\Session;
use SineMacula\Laravel\Authentication\Contracts\TenantAuthenticationPolicy;
use SineMacula\Laravel\Authentication\Database\WriteConnection;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Proofs\SessionProofs;
use SineMacula\Laravel\Authentication\Requirements\ProofSource;
use SineMacula\Laravel\Authentication\Requirements\RequirementJudge;
use SineMacula\Laravel\Authentication\Sessions\Enums\SessionStatus;
use SineMacula\Laravel\Authentication\Tenancy\Enums\TenantPolicyStanding;

/**
 * Judges a session, or a sign-in about to write one, against the authentication
 * policy of the tenant it is to act in.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class TenantPolicyCheck
{
    /**
     * Disallow instantiation; utility container only.
     */
    private function __construct() {}

    /**
     * Ask the tenant's policy and judge the session, or the sign-in's evidence,
     * against it.
     *
     * @param  string  $guard
     * @param  \SineMacula\Laravel\Authentication\Admission\Admitted  $admitted
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Session  $session
     * @param  ?\SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @param  \Carbon\CarbonImmutable  $now
     * @param  \SineMacula\Laravel\Authentication\Requirements\ProofSource  $source
     * @return \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyVerdict
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    public static function check(
        string $guard,
        Admitted $admitted,
        ?Session $session,
        ?ClientContext $client,
        CarbonImmutable $now,
        ProofSource $source = new ProofSource,
    ): TenantPolicyVerdict {
        if ($admitted->tenant === null) {
            return new TenantPolicyVerdict(TenantPolicyStanding::MET, null);
        }

        $context = new TenantPolicyContext($guard, $admitted->identity, $admitted->principal, $admitted->tenant, $session, $client, self::connectionOf($session, $source));

        try {
            return self::judge(self::requirementFor($context), $context, $now, $source);
        } finally {
            $context->expire();
        }
    }

    /**
     * Judge the session again against the tenant's policy on its current
     * proofs, a further factor only when it is not pending; `null` when it acts
     * in no tenant or records the very version answered.
     *
     * @param  string  $guard
     * @param  \SineMacula\Laravel\Authentication\Admission\Admitted  $admitted
     * @param  \SineMacula\Laravel\Authentication\Contracts\Session  $session
     * @param  ?\SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @param  \Closure(): bool  $pending
     * @param  \Carbon\CarbonImmutable  $now
     * @return ?\SineMacula\Laravel\Authentication\Tenancy\TenantPolicyVerdict
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    public static function again(string $guard, Admitted $admitted, Session $session, ?ClientContext $client, \Closure $pending, CarbonImmutable $now): ?TenantPolicyVerdict
    {
        if ($admitted->tenant === null) {
            return null;
        }

        $recorded = $session->getTenantPolicyVersion();
        $source   = new ProofSource(current: true);
        $context  = new TenantPolicyContext($guard, $admitted->identity, $admitted->principal, $admitted->tenant, $session, $client, self::connectionOf($session, $source), true);

        try {
            $requirement = self::requirementFor($context);

            if ($recorded !== null && $recorded === $requirement->version) {
                return null;
            }

            // A pending session's further factor is judged when it activates.
            $judged = !$requirement->factor->isEmpty() && $pending()
                ? new TenantRequirement($requirement->version, connections: $requirement->connections, acceptsFirstFactor: $requirement->acceptsFirstFactor)
                : $requirement;

            return self::judge($judged, $context, $now, $source);
        } finally {
            $context->expire();
        }
    }

    /**
     * Why a committed session no longer meets the tenant's policy as it answers
     * now; `null` when it does or records the very version answered.
     *
     * @param  string  $guard
     * @param  \SineMacula\Laravel\Authentication\Admission\Admitted  $admitted
     * @param  \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Authentication\Contracts\EloquentSession  $session
     * @param  \SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @param  \Carbon\CarbonImmutable  $now
     * @return ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    public static function shortfall(string $guard, Admitted $admitted, EloquentSession&Model $session, ClientContext $client, CarbonImmutable $now): ?FailureReason
    {
        // Read as stored: the copy given may predate an activation or a return
        // to pending made since in the same transaction.
        $pending = static fn (): bool => $session->getConnection()->table($session->getTable())->useWritePdo()
            ->where($session->getKeyName(), $session->getKey())
            ->value($session->getStatusName()) === SessionStatus::PENDING->value;

        return match (self::again($guard, $admitted, $session, $client, $pending, $now)?->standing) {
            TenantPolicyStanding::SSO_REQUIRED              => FailureReason::SSO_REQUIRED,
            TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED => FailureReason::FIRST_FACTOR_NOT_ACCEPTED,
            TenantPolicyStanding::FACTOR_REQUIRED           => FailureReason::ADDITIONAL_FACTOR_REQUIRED,
            default                                         => null,
        };
    }

    /**
     * Finds the connection the policy's context reads lazily: the evidence's,
     * or the one the session's provenance records.
     *
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Session  $session
     * @param  \SineMacula\Laravel\Authentication\Requirements\ProofSource  $source
     * @return \Closure(): ?string
     */
    public static function connectionOf(?Session $session, ProofSource $source): \Closure
    {
        return static fn (): ?string => match (true) {
            $source->evidence !== null => $source->evidence->connectionId,
            $session === null          => null,
            default                    => SessionProofs::connectionId($session, $source->current),
        };
    }

    /**
     * What the tenant's policy requires of the session.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext  $context
     * @return \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public static function requirementFor(TenantPolicyContext $context): TenantRequirement
    {
        $policy = Container::getInstance()->make(TenantAuthenticationPolicy::class);

        return WriteConnection::during($context->tenant, static fn (): TenantRequirement => $policy->requirementFor($context));
    }

    /**
     * Judge the session, or the sign-in's evidence, against the tenant's
     * answer.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement  $requirement
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext  $context
     * @param  \Carbon\CarbonImmutable  $now
     * @param  \SineMacula\Laravel\Authentication\Requirements\ProofSource  $source
     * @return \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyVerdict
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    public static function judge(TenantRequirement $requirement, TenantPolicyContext $context, CarbonImmutable $now, ProofSource $source): TenantPolicyVerdict
    {
        if ($requirement->connections !== null && !$requirement->admitsConnection($context->connectionId())) {
            return new TenantPolicyVerdict(TenantPolicyStanding::SSO_REQUIRED, $requirement->version);
        }

        if (!$requirement->acceptsFirstFactor) {
            return new TenantPolicyVerdict(TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED, $requirement->version);
        }

        $firstFactor = $requirement->factor->isEmpty() ? null : RequirementJudge::firstFactor($context->session, null, $source);
        $factor      = new TenantFactor($context->tenant, $requirement->factor);

        return RequirementJudge::isMet($context->application, $context->identity, $context->session, $firstFactor, $now, $source, $factor)
            ? new TenantPolicyVerdict(TenantPolicyStanding::MET, $requirement->version, firstFactor: $firstFactor)
            : new TenantPolicyVerdict(TenantPolicyStanding::FACTOR_REQUIRED, $requirement->version, $requirement->factor, $firstFactor);
    }
}
