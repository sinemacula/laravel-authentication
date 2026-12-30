<?php

declare(strict_types = 1);

namespace Tests\Integration\Passwords;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\AuthenticationServiceProvider;
use SineMacula\Laravel\Authentication\Codes\Enums\CodePurpose;
use SineMacula\Laravel\Authentication\Events\PasswordResetRequested;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Guards\JwtGuard;
use SineMacula\Laravel\Authentication\Passwords\Enums\ResetStatus;
use SineMacula\Laravel\Authentication\Passwords\SendPasswordReset;
use Tests\Concerns\InteractsWithPasswordResets;
use Tests\TestCase;

/**
 * Integration tests of a password reset's delivery on a worker-backed queue.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SendPasswordReset::class)]
final class QueuedPasswordResetTest extends TestCase
{
    use InteractsWithPasswordResets;

    /**
     * Rows of each way a reset is delivered.
     *
     * @return iterable<string, array{0: string}>
     */
    public static function provideChannels(): iterable
    {
        yield from [
            'a link' => ['link'],
            'a code' => ['code'],
        ];
    }

    /**
     * The queued payload holds no secret or identifier, and what a worker
     * delivers resets the password.
     *
     * @param  string  $channel
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideChannels')]
    public function testThePayloadIsEncryptedAndAWorkerDelivers(string $channel): void
    {
        $this->useDatabaseQueue();

        self::seedResettable();

        $request = $channel === 'link'
            ? $this->passwords()->sendResetLink(['email' => self::EMAIL], self::requestClient())
            : $this->passwords()->sendResetCode('phone', ['phone' => self::PHONE], self::requestClient());

        $payload = DB::table('jobs')->value('payload');

        self::assertTrue($request->isSent());
        self::assertIsString($payload);
        self::assertSame([0, 0], [$this->links->count(), $this->codes->count()]);

        $this->recordEvents([PasswordResetRequested::class]);

        Artisan::call('queue:work', ['connection' => 'database', '--once' => true, '--stop-when-empty' => true]);

        self::assertEquals(self::requestClient(), $this->recordedEvent(PasswordResetRequested::class)->context->client);

        $secret = $channel === 'link' ? $this->links->lastTokenFor(self::EMAIL) : $this->codes->lastCodeFor(self::PHONE, CodePurpose::PASSWORD_RESET);

        self::assertIsString($secret);
        self::assertSame(0, DB::table('jobs')->count());

        foreach ([$secret, self::EMAIL, self::PHONE, 'IssuedCode', 'issueId', 'identifier'] as $plain) {
            self::assertStringNotContainsString($plain, $payload);
        }

        $result = $channel === 'link'
            ? $this->passwords()->reset(['email' => self::EMAIL, 'token' => $secret, 'password' => self::NEW_PASSWORD], self::requestClient())
            : $this->passwords()->resetWithCode(
                'phone',
                ['phone' => self::PHONE, 'challenge' => self::challenge(), 'code' => $secret, 'password' => self::NEW_PASSWORD],
                self::requestClient(),
            );

        self::assertSame(ResetStatus::RESET, $result->status);
    }

    /**
     * A reset requested through another driver's jwt guard is delivered through
     * the jwt guard.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAResetRequestedThroughAnotherDriversJwtGuardIsDeliveredThroughTheJwtGuard(): void
    {
        $this->useDatabaseQueue();

        $identity = self::seedResettable();

        config()->set('auth.guards.copied', ['driver' => 'copied_jwt', 'provider' => 'password_identities']);

        Auth::extend('copied_jwt', static fn (Application $app): JwtGuard => AuthenticationServiceProvider::createJwtGuard($app, 'web', config()->array('auth.guards.web')));

        self::assertTrue(Auth::passwords('copied')->sendResetLink(['email' => self::EMAIL], self::requestClient())->isSent());

        Artisan::call('queue:work', ['connection' => 'database', '--once' => true, '--stop-when-empty' => true]);

        $link = $this->links->sent()[0] ?? null;

        self::assertNotNull($link);
        self::assertSame('web', $link->guard);
        self::assertIsModel($identity, $link->identity);
        self::assertTrue(
            $this->passwords()->reset(['email' => self::EMAIL, 'token' => $link->token()->reveal(), 'password' => self::NEW_PASSWORD], self::requestClient())->isReset(),
        );
    }

    /**
     * Create Laravel's database queue table and make it the default queue.
     *
     * @return void
     */
    private function useDatabaseQueue(): void
    {
        Schema::create('jobs', static function (Blueprint $blueprint): void {
            $blueprint->id();
            $blueprint->string('queue')->index();
            $blueprint->longText('payload');
            $blueprint->unsignedTinyInteger('attempts');
            $blueprint->unsignedInteger('reserved_at')->nullable();
            $blueprint->unsignedInteger('available_at');
            $blueprint->unsignedInteger('created_at');
        });

        $this->beforeApplicationDestroyed(static function (): void {
            Schema::dropIfExists('jobs');
        });

        config()->set('queue.default', 'database');
        config()->set('queue.connections.database', ['driver' => 'database', 'table' => 'jobs', 'queue' => 'default', 'retry_after' => 90]);
    }
}
