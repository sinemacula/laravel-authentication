<?php

declare(strict_types = 1);

namespace Tests\Feature\Passwords;

use Carbon\CarbonImmutable;
use Illuminate\Auth\RequestGuard;
use Illuminate\Foundation\Application;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\AuthenticationServiceProvider;
use SineMacula\Laravel\Authentication\Codes\CodeBinding;
use SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose;
use SineMacula\Laravel\Authentication\Codes\IssuedCode;
use SineMacula\Laravel\Authentication\Codes\OneTimeCodes;
use SineMacula\Laravel\Authentication\Contracts\PasswordResetLinkSender;
use SineMacula\Laravel\Authentication\Events\AuthenticationFailed;
use SineMacula\Laravel\Authentication\Events\EventContext;
use SineMacula\Laravel\Authentication\Events\PasswordResetRequested;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Guards\ApiKeyGuard;
use SineMacula\Laravel\Authentication\Guards\JwtGuard;
use SineMacula\Laravel\Authentication\Passwords\SendPasswordReset;
use SineMacula\Laravel\Authentication\Support\IdentifierCoercion;
use Tests\Concerns\InteractsWithPasswordResets;
use Tests\TestCase;

/**
 * Feature tests of the password reset delivery job.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SendPasswordReset::class)]
final class SendPasswordResetTest extends TestCase
{
    use InteractsWithPasswordResets;

    /**
     * The delivery job delivers only reset purposes, for a jwt guard, and only
     * while its token or code is live.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheDeliveryJobRefusesWhatItCannotDeliver(): void
    {
        self::seedResettable();

        $codes  = app(OneTimeCodes::class);
        $issued = $codes->issue(CodeBinding::signIn('web', 'email', self::EMAIL), CarbonImmutable::now());

        self::assertInstanceOf(IssuedCode::class, $issued);

        try {
            (new SendPasswordReset(CodeBinding::signIn('web', 'email', self::EMAIL), $issued))->handle(app());
            self::fail('A sign-in code was delivered as a reset.');
        } catch (\LogicException $exception) {
            self::assertSame(SendPasswordReset::class . ' delivers only password reset links and codes, not [sign_in] codes.', $exception->getMessage());
        }

        config()->set('auth.guards.session', ['driver' => 'session', 'provider' => 'password_identities']);

        try {
            (new SendPasswordReset(CodeBinding::passwordReset('session', 'email', self::EMAIL), $issued))->handle(app());
            self::fail('A reset was delivered for a session guard.');
        } catch (\InvalidArgumentException $exception) {
            self::assertSame('Auth guard [session] is not a jwt guard, so it sends no password resets.', $exception->getMessage());
        }

        $binding = CodeBinding::passwordResetLink('web', 'email', self::EMAIL);
        $first   = $codes->issueToken($binding, CarbonImmutable::now(), 3600);
        $second  = $codes->issueToken($binding, CarbonImmutable::now()->addMinute(), 3600);

        self::assertInstanceOf(IssuedCode::class, $first);
        self::assertInstanceOf(IssuedCode::class, $second);

        (new SendPasswordReset($binding, $first))->handle(app());

        self::assertSame(0, $this->links->count());

        (new SendPasswordReset($binding, $second))->handle(app());

        self::assertSame($second->code(), $this->links->lastTokenFor(self::EMAIL));
    }

    /**
     * Provide the reset purposes.
     *
     * @return iterable<string, array{\SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose}>
     */
    public static function providePurposes(): iterable
    {
        yield 'a link' => [CodePurpose::PASSWORD_RESET_LINK];
        yield 'a code' => [CodePurpose::PASSWORD_RESET];
    }

    /**
     * A delivered request is reported with the identity, the client that asked
     * and when it asked, and no secret.
     *
     * @param  \SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose  $purpose
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('providePurposes')]
    public function testADeliveredRequestIsReported(CodePurpose $purpose): void
    {
        $identity = self::seedResettable();
        $asked    = CarbonImmutable::now();
        $job      = $this->job('web', $purpose, new EventContext('web', self::requestClient()));

        CarbonImmutable::setTestNow($asked->addMinutes(2));

        $this->recordEvents([PasswordResetRequested::class, AuthenticationFailed::class]);

        $job->handle(app());

        $event = $this->recordedEvent(PasswordResetRequested::class);

        self::assertSame([PasswordResetRequested::class], $this->recordedClasses());
        self::assertSame(['web', IdentifierCoercion::stringify($identity->getKey())], [$event->context->guard, $event->context->identityId]);
        self::assertEquals(self::requestClient(), $event->context->client);
        self::assertSame(['email', $purpose, $job->issued->issueId], [$event->type, $event->purpose, $event->requestId]);
        self::assertTrue($asked->equalTo($event->requestedAt));
        self::assertTrue($asked->addMinutes(2)->equalTo($event->context->occurredAt));
        self::assertTrue($job->issued->expiresAt->equalTo($event->expiresAt));
        self::assertNotContains($job->issued->code(), get_object_vars($event));
        self::assertSame(1, $this->links->count() + $this->codes->count());
    }

    /**
     * A request is reported before its delivery fails, and again under the same
     * id and time when it is retried.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARetriedRequestIsReportedUnderTheSameId(): void
    {
        self::seedResettable();

        $job    = $this->job('web', request: new EventContext('web', self::requestClient()));
        $sender = \Mockery::mock(PasswordResetLinkSender::class);
        $sender->shouldReceive('send')->twice()->andThrow(new \RuntimeException('The gateway is down.'));

        app()->instance(PasswordResetLinkSender::class, $sender);

        $this->recordEvents([PasswordResetRequested::class]);

        foreach (range(1, 2) as $attempt) {
            try {
                $job->handle(app());
                self::fail("Attempt {$attempt} was delivered.");
            } catch (\RuntimeException $exception) {
                self::assertSame('The gateway is down.', $exception->getMessage());
            }

            CarbonImmutable::setTestNow(CarbonImmutable::now()->addMinute());
        }

        [$first, $second] = $this->recordedAs(PasswordResetRequested::class);

        self::assertSame($first->requestId, $second->requestId);
        self::assertTrue($first->requestedAt->equalTo($second->requestedAt));
    }

    /**
     * A request a newer one replaced is neither delivered nor reported.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReplacedRequestIsNotReported(): void
    {
        self::seedResettable();

        $job = $this->job('web', request: new EventContext('web', self::requestClient()));

        app(OneTimeCodes::class)->issueToken($job->binding, CarbonImmutable::now()->addMinute(), 3600);

        $this->recordEvents([PasswordResetRequested::class, AuthenticationFailed::class]);

        $job->handle(app());

        self::assertSame([], $this->recordedClasses());
    }

    /**
     * A job queued before jobs carried their request is delivered, unreported.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAJobQueuedWithoutItsRequestIsDeliveredUnreported(): void
    {
        self::seedResettable();

        $queued = serialize($this->job('web'));
        $older  = preg_replace_callback(
            '/^(O:\d+:"[^"]+":)(\d+)(:\{.*)s:7:"request";N;/s',
            static fn (array $match): string => $match[1] . ((int) $match[2] - 1) . $match[3],
            $queued,
            count: $replaced,
        );
        $job = unserialize((string) $older);

        self::assertSame(1, $replaced);
        self::assertInstanceOf(SendPasswordReset::class, $job);

        $this->recordEvents([PasswordResetRequested::class]);

        $job->handle(app());

        self::assertSame(1, $this->links->count());
        self::assertSame([], $this->recordedClasses());
    }

    /**
     * A job naming a guard of another driver is refused, even one resolving to
     * the jwt guard.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAJobNamingAnotherDriversJwtGuardThrows(): void
    {
        self::seedResettable();

        config()->set('auth.guards.copied', ['driver' => 'copied_jwt', 'provider' => 'password_identities']);

        Auth::extend('copied_jwt', static fn (Application $app): JwtGuard => AuthenticationServiceProvider::createJwtGuard($app, 'web', config()->array('auth.guards.web')));

        self::assertInstanceOf(JwtGuard::class, Auth::manager()->guard('copied'));

        try {
            $this->job('copied')->handle(app());
            self::fail('A reset was delivered through a guard without the jwt driver.');
        } catch (\InvalidArgumentException $exception) {
            self::assertSame('Auth guard [copied] is not a jwt guard, so it sends no password resets.', $exception->getMessage());
        }

        self::assertSame(0, $this->links->count());
    }

    /**
     * A job for a jwt driver replaced by a foreign guard has no provider and
     * sends nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAJobForAJwtDriverReplacedByAnotherGuardThrows(): void
    {
        self::seedResettable();

        $job      = $this->job('web');
        $expected = sprintf('Auth guard [web] has the jwt driver but resolves to %s, not a package guard, so it sends no password resets.', RequestGuard::class);

        Auth::extend('jwt', static fn (): RequestGuard => new RequestGuard(static fn (): null => null, request()));
        Auth::forgetGuards();

        try {
            $job->handle(app());
            self::fail('A reset was delivered through a guard that is not the package\'s.');
        } catch (\LogicException $exception) {
            self::assertSame($expected, $exception->getMessage());
        }

        self::assertSame(0, $this->links->count());
    }

    /**
     * A job for a jwt driver replaced by another package guard sends through
     * its provider.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAJobForAJwtDriverReplacedByAnotherPackageGuardSendsThroughItsProvider(): void
    {
        $identity = self::seedResettable();
        $job      = $this->job('web');

        Auth::extend('jwt', static fn (Application $app, string $name, array $config): ApiKeyGuard => AuthenticationServiceProvider::createApiKeyGuard($app, $name, $config));
        Auth::forgetGuards();

        self::assertInstanceOf(ApiKeyGuard::class, Auth::manager()->guard('web'));

        $job->handle(app());

        $link = $this->links->sent()[0] ?? null;

        self::assertNotNull($link);
        self::assertSame(1, $this->links->count());
        self::assertSame(['web', $job->issued->code()], [$link->guard, $link->token()->reveal()]);
        self::assertIsModel($identity, $link->identity);
    }

    /**
     * The delivery job of a live reset link or code for the seeded email, bound
     * to the guard.
     *
     * @param  string  $guard
     * @param  \SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose  $purpose
     * @param  ?\SineMacula\Laravel\Authentication\Events\EventContext  $request
     * @return \SineMacula\Laravel\Authentication\Passwords\SendPasswordReset
     *
     * @throws \Throwable
     */
    private function job(string $guard, CodePurpose $purpose = CodePurpose::PASSWORD_RESET_LINK, ?EventContext $request = null): SendPasswordReset
    {
        $link    = $purpose === CodePurpose::PASSWORD_RESET_LINK;
        $codes   = app(OneTimeCodes::class);
        $binding = $link ? CodeBinding::passwordResetLink($guard, 'email', self::EMAIL) : CodeBinding::passwordReset($guard, 'email', self::EMAIL);
        $issued  = $link ? $codes->issueToken($binding, CarbonImmutable::now(), 3600) : $codes->issue($binding, CarbonImmutable::now());

        self::assertInstanceOf(IssuedCode::class, $issued);

        return new SendPasswordReset($binding, $issued, $request);
    }
}
