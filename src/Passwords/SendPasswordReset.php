<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Passwords;

use Carbon\CarbonImmutable;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Queue\InteractsWithQueue;
use SineMacula\Laravel\Authentication\Codes\CodeBinding;
use SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose;
use SineMacula\Laravel\Authentication\Codes\IssuedCode;
use SineMacula\Laravel\Authentication\Codes\OneTimeCodeMessage;
use SineMacula\Laravel\Authentication\Codes\OneTimeCodes;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Contracts\OneTimeCodeSender;
use SineMacula\Laravel\Authentication\Contracts\PasswordResetLinkSender;
use SineMacula\Laravel\Authentication\Events\AuthenticationFailed;
use SineMacula\Laravel\Authentication\Events\Enums\AuthenticationFlow;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Events\EventContext;
use SineMacula\Laravel\Authentication\Events\PasswordResetRequested;
use SineMacula\Laravel\Authentication\Runtime\GuardContext;
use SineMacula\Laravel\Authentication\Runtime\JwtGuardContexts;

/**
 * Delivers a password reset link or code outside the request that asked for it,
 * so its response and timing do not reveal whether anyone holds the identifier.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class SendPasswordReset implements ShouldBeEncrypted, ShouldQueue
{
    use InteractsWithQueue, Queueable;

    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Authentication\Codes\CodeBinding  $binding
     * @param  \SineMacula\Laravel\Authentication\Codes\IssuedCode  $issued
     * @param  ?\SineMacula\Laravel\Authentication\Events\EventContext  $request
     */
    public function __construct(

        /** What the token or code is bound to. */
        public readonly CodeBinding $binding,

        /** The token or code, its issuance and its expiry. */
        public readonly IssuedCode $issued,

        /** The client that asked, and when; unset on a job queued by a version without it. */
        public readonly ?EventContext $request = null,
    ) {}

    /**
     * Report the request and send the link or code when it is still live and
     * its recipient may reset its password; report who may not.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    public function handle(Container $container): void
    {
        $binding = $this->binding;
        $context = self::guardContext($container, $binding);

        if (!$container->make(OneTimeCodes::class)->isCurrent($binding, $this->issued->issueId, CarbonImmutable::now()->startOfSecond())) {
            return;
        }

        $recipient = ResetRecipient::find($context->name(), $context->provider(), $binding, $container);

        $this->report($context, $recipient);

        if (!$recipient instanceof Identity) {
            return;
        }

        if ($binding->purpose === CodePurpose::PASSWORD_RESET_LINK) {

            $container->make(PasswordResetLinkSender::class)->send(
                new PasswordResetLink($binding->guard, $binding->type, $binding->identifier, $this->issued->secret(), $this->issued->expiresAt, $recipient),
            );

            return;
        }

        $container->make(OneTimeCodeSender::class)->send(
            new OneTimeCodeMessage($binding->guard, $binding->purpose, $binding->type, $binding->identifier, $this->issued->secret(), $this->issued->expiresAt, $recipient),
        );
    }

    /**
     * Report the request for the recipient, or why it reaches no one.
     *
     * @param  \SineMacula\Laravel\Authentication\Runtime\GuardContext  $context
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity|\SineMacula\Laravel\Authentication\Events\Enums\FailureReason  $recipient
     * @return void
     */
    private function report(GuardContext $context, FailureReason|Identity $recipient): void
    {
        // Unset, not null, on a job queued before the property existed
        if (!isset($this->request)) {
            return;
        }

        $client = $this->request->client;

        $context->dispatch(
            $recipient instanceof FailureReason
                ? new AuthenticationFailed(new EventContext($context->name(), $client), AuthenticationFlow::PASSWORD_RESET, $recipient, $this->binding->identifier)
                : new PasswordResetRequested(
                    new EventContext($context->name(), $client, $recipient),
                    $this->binding->type,
                    $this->binding->purpose,
                    $this->issued->issueId,
                    $this->request->occurredAt,
                    $this->issued->expiresAt,
                ),
        );
    }

    /**
     * The context of the guard the reset was requested through, which must be a
     * jwt guard (see `JwtGuardContexts`), for a binding of a reset purpose.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \SineMacula\Laravel\Authentication\Codes\CodeBinding  $binding
     * @return \SineMacula\Laravel\Authentication\Runtime\GuardContext
     *
     * @throws \LogicException
     */
    private static function guardContext(Container $container, CodeBinding $binding): GuardContext
    {
        if ($binding->purpose !== CodePurpose::PASSWORD_RESET && $binding->purpose !== CodePurpose::PASSWORD_RESET_LINK) {
            throw new \LogicException(sprintf('%s delivers only password reset links and codes, not [%s] codes.', self::class, $binding->purpose->value));
        }

        return JwtGuardContexts::named($container, $binding->guard, 'password resets');
    }
}
