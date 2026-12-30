<?php

declare(strict_types = 1);

namespace Tests\Unit\Events;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Illuminate\Queue\SerializesModels;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose;
use SineMacula\Laravel\Authentication\Contracts\AuthenticationEvent;
use SineMacula\Laravel\Authentication\Events\EventContext;
use SineMacula\Laravel\Authentication\Events\PasswordResetRequested;
use SineMacula\Laravel\Authentication\Http\ClientContext;

/**
 * Unit tests for the PasswordResetRequested event.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasswordResetRequested::class)]
final class PasswordResetRequestedTest extends TestCase
{
    /**
     * A request keeps its values through a round trip and leaves its dispatch
     * to the package.
     *
     * @return void
     */
    public function testARequestKeepsItsValues(): void
    {
        $context     = new EventContext('web', new ClientContext('203.0.113.7', 'Browser/1.0'));
        $requestedAt = CarbonImmutable::parse('2027-03-01 09:00:00');
        $expiresAt   = CarbonImmutable::parse('2027-03-01 10:00:00');
        $event       = new PasswordResetRequested($context, 'email', CodePurpose::PASSWORD_RESET_LINK, 'request-1', $requestedAt, $expiresAt);

        self::assertInstanceOf(AuthenticationEvent::class, $event);
        self::assertNotInstanceOf(ShouldDispatchAfterCommit::class, $event);
        self::assertNotContains(SerializesModels::class, class_uses_recursive($event));
        self::assertSame($context, $event->context());

        $copy = unserialize(serialize($event));

        self::assertInstanceOf(PasswordResetRequested::class, $copy);
        self::assertEquals($event, $copy);
        self::assertSame(['email', CodePurpose::PASSWORD_RESET_LINK, 'request-1'], [$copy->type, $copy->purpose, $copy->requestId]);
    }
}
