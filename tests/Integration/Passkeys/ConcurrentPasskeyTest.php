<?php

declare(strict_types = 1);

namespace Tests\Integration\Passkeys;

use Carbon\CarbonImmutable;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authentication\Contracts\AdditionalFactorPolicy;
use SineMacula\Laravel\Authentication\Contracts\RequirementCheck;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Models\Passkey;
use SineMacula\Laravel\Authentication\Passkeys\Enums\PasskeyRegistrationStatus;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyChallenges;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyCredentials;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyService;
use SineMacula\Laravel\Authentication\Proofs\Enums\Purpose;
use SineMacula\Laravel\Authentication\Proofs\ProofBinding;
use Tests\Concerns\InteractsWithPasskeys;
use Tests\Concerns\InteractsWithSessions;
use Tests\Fixtures\Factors\AlwaysRequireAdditionalFactor;
use Tests\Fixtures\Passkeys\VirtualAuthenticator;
use Tests\Fixtures\Tenancy\ProofJudgingRequirementCheck;
use Tests\Integration\Fixtures\IntegrationIdentity;
use Tests\TestCase;

/**
 * Races two passkey ceremonies in separate processes on PostgreSQL and MySQL.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasskeyChallenges::class)]
#[CoversClass(PasskeyCredentials::class)]
#[CoversClass(PasskeyAssertions::class)]
#[CoversClass(PasskeyService::class)]
final class ConcurrentPasskeyTest extends TestCase
{
    use InteractsWithPasskeys, InteractsWithSessions;

    /** @var int How long the first ceremony holds its transaction open once the second has started, in microseconds. */
    private const int HOLD_MICROSECONDS = 1000000;

    /** @var float The least time, in seconds, the second ceremony must have waited to show it waited on the first. */
    private const float LEAST_WAIT_SECONDS = 0.5;

    /** @var int How long the second ceremony waits to be started before giving up, in seconds. */
    private const int START_TIMEOUT_SECONDS = 10;

    /** @var string Directory the second ceremony reports its outcome in. */
    private string $outcomes;

    /**
     * Skip where processes cannot share the database, freeze the clocks and
     * create the tables.
     *
     * @return void
     *
     * @throws \Random\RandomException
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        if (DB::connection()->getDriverName() === 'sqlite' || !function_exists('pcntl_fork')) {
            self::markTestSkipped('Racing processes need a shared database server and pcntl.');
        }

        $now = CarbonImmutable::createStrict(2026, 4, 6, 12, 0, 0);

        Carbon::setTestNow($now);
        CarbonImmutable::setTestNow($now);

        $this->createSessionTables();

        $this->outcomes = sys_get_temp_dir() . '/passkey-race-' . bin2hex(random_bytes(8));

        mkdir($this->outcomes);
    }

    /**
     * Remove the outcomes, drop the tables and release the clocks.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        foreach (glob(($this->outcomes ?? sys_get_temp_dir() . '/none') . '/*') ?: [] as $file) {
            unlink($file);
        }

        if (isset($this->outcomes) && is_dir($this->outcomes)) {
            rmdir($this->outcomes);
        }

        $this->dropSessionTables();

        Carbon::setTestNow();
        CarbonImmutable::setTestNow();

        parent::tearDown();
    }

    /**
     * Only the first of two answers to one challenge proceeds.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyTheFirstOfTwoAnswersToAChallengeProceeds(): void
    {
        $identity = $this->seedIdentity();

        $this->registerPasskey($identity);

        $options  = self::factorCeremony(Auth::passkeys('api'), $identity);
        $response = $this->authenticator()->get($options->options);

        [$first, $second] = $this->race(
            static fn (): ?string => Auth::passkeys('api')->verifyFactor(
                $identity,
                self::factorBinding($identity),
                $options->challengeId,
                $response,
                self::requestClient(),
            )->reason?->value,
            static fn (): ?string => self::verifyPasskeyFactor(IntegrationIdentity::query()->findOrFail($identity->id), $options->challengeId, $response)->reason?->value,
            commitFirst: true,
        );

        self::assertNull($first);
        self::assertSame(FailureReason::PASSKEY_CHALLENGE_USED->value, $second['outcome']);
        self::assertGreaterThanOrEqual(self::LEAST_WAIT_SECONDS, $second['waited']);
        self::assertSame(1, Passkey::query()->sole()->sign_count);
    }

    /**
     * An answer waiting on one that rolls back uses the challenge.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnAnswerWaitingOnOneThatRollsBackUsesTheChallenge(): void
    {
        $identity = $this->seedIdentity();

        $this->registerPasskey($identity);

        $options  = self::factorCeremony(Auth::passkeys('api'), $identity);
        $response = $this->authenticator()->get($options->options);

        [$first, $second] = $this->race(
            static fn (): ?string => Auth::passkeys('api')->verifyFactor(
                $identity,
                self::factorBinding($identity),
                $options->challengeId,
                $response,
                self::requestClient(),
            )->reason?->value,
            static fn (): ?string => self::verifyPasskeyFactor(IntegrationIdentity::query()->findOrFail($identity->id), $options->challengeId, $response)->reason?->value,
            commitFirst: false,
        );

        self::assertNull($first);
        self::assertNull($second['outcome']);
        self::assertGreaterThanOrEqual(self::LEAST_WAIT_SECONDS, $second['waited']);
        self::assertSame(1, Passkey::query()->sole()->sign_count);
    }

    /**
     * Only the first of two assertions read against one count moves it; the
     * other is refused as a regression.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyTheFirstOfTwoAssertionsReadAgainstOneCountMovesIt(): void
    {
        $identity = $this->seedIdentity();

        $this->registerPasskey($identity);

        $firstOptions  = self::factorCeremony(Auth::passkeys('api'), $identity);
        $secondOptions = self::factorCeremony(Auth::passkeys('api'), $identity);
        $firstAnswer   = $this->authenticator()->get($firstOptions->options);
        $secondAnswer  = $this->authenticator()->get($secondOptions->options);

        [$first, $second] = $this->race(
            static fn (): ?string => Auth::passkeys('api')->verifyFactor(
                $identity,
                self::factorBinding($identity),
                $firstOptions->challengeId,
                $firstAnswer,
                self::requestClient(),
            )->reason?->value,
            static fn (): ?string => self::verifyPasskeyFactor(IntegrationIdentity::query()->findOrFail($identity->id), $secondOptions->challengeId, $secondAnswer)
                ->reason?->value,
            commitFirst: true,
        );

        self::assertNull($first);
        self::assertSame(FailureReason::PASSKEY_COUNTER_REGRESSED->value, $second['outcome']);
        self::assertGreaterThanOrEqual(self::LEAST_WAIT_SECONDS, $second['waited']);
        self::assertSame(1, Passkey::query()->sole()->sign_count);
    }

    /**
     * Only the first of two registrations of one credential stores it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyTheFirstOfTwoRegistrationsOfACredentialStoresIt(): void
    {
        $identity = $this->seedIdentity();
        $other    = $this->seedIdentity('grace@example.test');
        $rawId    = random_bytes(32);

        $mine   = Auth::passkeys('api')->registrationOptions($identity, self::USER_NAME, self::requestClient());
        $theirs = Auth::passkeys('api')->registrationOptions($other, 'grace@example.test', self::requestClient());

        $myAnswer    = $this->authenticator()->create($mine->options, id: $rawId);
        $theirAnswer = (new VirtualAuthenticator(self::ORIGIN))->create($theirs->options, id: $rawId);

        [$first, $second] = $this->race(
            static fn (): string => Auth::passkeys('api')->register($identity, $mine->challengeId, $myAnswer, self::requestClient())->status->value,
            static fn (): string => Auth::passkeys('api')->register(
                IntegrationIdentity::query()->findOrFail($other->id),
                $theirs->challengeId,
                $theirAnswer,
                self::requestClient(),
            )->status->value,
            commitFirst: true,
        );

        self::assertSame(PasskeyRegistrationStatus::REGISTERED->value, $first);
        self::assertSame(PasskeyRegistrationStatus::ALREADY_REGISTERED->value, $second['outcome']);
        self::assertGreaterThanOrEqual(self::LEAST_WAIT_SECONDS, $second['waited']);
        self::assertSame([(string) $identity->id], Passkey::query()->pluck('authenticatable_id')->all());
    }

    /**
     * A registration waiting on the discarding of its pending session is
     * refused as `pending_invalid`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARegistrationWaitingOnTheDiscardingOfItsPendingSessionIsRefused(): void
    {
        $identity = $this->seedIdentity();

        app()->instance(AdditionalFactorPolicy::class, new AlwaysRequireAdditionalFactor);
        app()->instance(RequirementCheck::class, new ProofJudgingRequirementCheck);

        $pending = $this->sessions()->signIn('password', self::credentials(), self::requestContext());

        self::assertNotNull($pending->pending);
        self::assertNotNull($pending->credential);

        $credential = $pending->credential;
        $binding    = new ProofBinding($identity, 'api', $pending->pending->id, Purpose::ENROLLMENT);
        $options    = Auth::passkeys('api')->registrationOptions($identity, self::USER_NAME, self::requestClient(), null, $binding);
        $answer     = $this->authenticator()->create($options->options);

        [$first, $second] = $this->race(
            static fn (): string => Auth::sessions('api')->discard($credential, self::requestClient()) ? 'discarded' : 'kept',
            static fn (): string => Auth::passkeys('api')
                ->register(IntegrationIdentity::query()->findOrFail($identity->id), $options->challengeId, $answer, self::requestClient(), null, $credential)
                ->status->value,
            commitFirst: true,
        );

        self::assertSame('discarded', $first);
        self::assertSame(PasskeyRegistrationStatus::PENDING_INVALID->value, $second['outcome']);
        self::assertGreaterThanOrEqual(self::LEAST_WAIT_SECONDS, $second['waited']);
        self::assertSame(0, Passkey::query()->count());
    }

    /**
     * Configure the guards and their relying party.
     *
     * @param  mixed  $app
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    #[\Override]
    protected function defineEnvironment(mixed $app): void
    {
        parent::defineEnvironment($app);

        assert($app instanceof Application);

        $config = $app->make(ConfigRepository::class);

        self::configureSessionGuards($config);
        self::configurePasskeys($config);
    }

    /**
     * Run the first ceremony in a held transaction and the second in a forked
     * process, and return both outcomes.
     *
     * @param  \Closure(): ?string  $first
     * @param  \Closure(): ?string  $second
     * @param  bool  $commitFirst
     * @return array{0: ?string, 1: array<array-key, mixed>}
     *
     * @throws \Throwable
     */
    private function race(\Closure $first, \Closure $second, bool $commitFirst): array
    {
        DB::disconnect();

        $pid = pcntl_fork();

        if ($pid === 0) {
            $this->runInChild($second);
        }

        DB::beginTransaction();

        $outcome = $first();

        touch("{$this->outcomes}/start");
        usleep(self::HOLD_MICROSECONDS);

        $commitFirst ? DB::commit() : DB::rollBack();

        pcntl_waitpid($pid, $status);

        $other = json_decode((string) file_get_contents("{$this->outcomes}/outcome"), true, flags: JSON_THROW_ON_ERROR);

        self::assertIsArray($other);
        self::assertArrayNotHasKey('error', $other);

        return [$outcome, $other];
    }

    /**
     * Run the ceremony in the forked process, report its outcome and exit
     * without the parent's shutdown.
     *
     * @param  \Closure(): ?string  $ceremony
     * @return never
     */
    private function runInChild(\Closure $ceremony): never
    {
        try {
            $deadline = microtime(true) + self::START_TIMEOUT_SECONDS;

            while (!is_file("{$this->outcomes}/start") && microtime(true) < $deadline) {
                usleep(5000);
            }

            $started = microtime(true);
            $outcome = ['outcome' => $ceremony(), 'waited' => microtime(true) - $started];
        } catch (\Throwable $e) {
            $outcome = ['error' => $e->getMessage()];
        }

        file_put_contents("{$this->outcomes}/outcome", json_encode($outcome));

        posix_kill(posix_getpid(), SIGKILL);

        exit(1);
    }
}
