<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Events;

use Carbon\CarbonImmutable;
use SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose;
use SineMacula\Laravel\Authentication\Contracts\AuthenticationEvent;

/**
 * Dispatched by the delivery job just before a requested password reset link or
 * code is sent, and again if the job is retried.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class PasswordResetRequested implements AuthenticationEvent
{
    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Authentication\Events\EventContext  $context
     * @param  string  $type
     * @param  \SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose  $purpose
     * @param  string  $requestId
     * @param  \Carbon\CarbonImmutable  $requestedAt
     * @param  \Carbon\CarbonImmutable  $expiresAt
     */
    public function __construct(

        /** The identity whose password would be reset, and the client that asked. */
        public EventContext $context,

        /** Type of the identifier the reset was requested for, for example `email`. */
        public string $type,

        /** Whether a link or a code was requested. */
        public CodePurpose $purpose,

        /** Identifier of the request, the same on every retry of its delivery. */
        public string $requestId,

        /** When the reset was requested; the context's `occurredAt` is when the job ran. */
        public CarbonImmutable $requestedAt,

        /** When the link or code expires. */
        public CarbonImmutable $expiresAt,
    ) {}

    /**
     * Return the identity whose password would be reset.
     *
     * @return \SineMacula\Laravel\Authentication\Events\EventContext
     */
    #[\Override]
    public function context(): EventContext
    {
        return $this->context;
    }
}
