<?php

declare(strict_types = 1);

namespace Tests\Feature\Passkeys;

use Carbon\CarbonImmutable;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Application;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Events\PasskeyAdded;
use SineMacula\Laravel\Authentication\Events\PasskeyUsed;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Authentication\Models\Passkey;
use SineMacula\Laravel\Authentication\Models\PasskeyChallenge;
use SineMacula\Laravel\Authentication\Passkeys\Enums\ChallengePurpose;
use SineMacula\Laravel\Authentication\Passkeys\Enums\ChallengeRefusal;
use SineMacula\Laravel\Authentication\Passkeys\Enums\PasskeyRegistrationStatus;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyChallenges;
use SineMacula\Laravel\Authentication\Passkeys\RelyingParty;
use SineMacula\Laravel\Authentication\Proofs\Enums\Purpose;
use SineMacula\Laravel\Authentication\Proofs\ProofBinding;
use Tests\Concerns\InteractsWithFoldingCollations;
use Tests\Concerns\InteractsWithPasskeys;
use Tests\Concerns\InteractsWithSessions;
use Tests\Integration\Fixtures\IntegrationIdentity;
use Tests\TestCase;

/**
 * Feature tests for passkey ceremony challenges: issue, single use, owner
 * matching and lifetime.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasskeyChallenges::class)]
final class PasskeyChallengesTest extends TestCase
{
    use InteractsWithFoldingCollations, InteractsWithPasskeys, InteractsWithSessions;

    /** @var string The key of an identity keyed by name. */
    private const string NAMED = 'alice';

    /** @var \Carbon\CarbonImmutable Frozen clock reference. */
    private CarbonImmutable $now;

    /**
     * Freeze the clocks and create the tables.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->now = CarbonImmutable::createStrict(2026, 4, 6, 12, 0, 0);

        Carbon::setTestNow($this->now);
        CarbonImmutable::setTestNow($this->now);

        $this->createSessionTables();
    }

    /**
     * Drop the tables and release the clocks.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        $this->dropSessionTables();

        Carbon::setTestNow();
        CarbonImmutable::setTestNow();

        parent::tearDown();
    }

    /**
     * An issued challenge records its ceremony, owner and options, and expires
     * after the lifetime.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnIssuedChallengeRecordsItsCeremony(): void
    {
        $identity = $this->seedIdentity();
        $issued   = self::challenges()->issue(ChallengePurpose::FACTOR, self::rp('api'), $identity, ['challenge' => 'abc'], $this->now);
        $stored   = PasskeyChallenge::query()->sole();

        self::assertSame([$stored->id, ['challenge' => 'abc']], [$issued->challengeId, $issued->options]);
        self::assertTrue($issued->expiresAt->equalTo($this->now->addSeconds(300)));
        self::assertSame(['factor', 'api', self::RP_ID], [$stored->purpose, $stored->guard, $stored->rp_id]);
        self::assertSame([IntegrationIdentity::class, (string) $identity->id], [$stored->authenticatable_type, $stored->authenticatable_id]);
        self::assertSame(['challenge' => 'abc'], $stored->options);
        self::assertTrue($stored->expires_at->equalTo($this->now->addSeconds(300)));
    }

    /**
     * A challenge is used up by the first matching answer; a second is told it
     * was used.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChallengeIsUsedUpOnce(): void
    {
        $identity = $this->seedIdentity();
        $issued   = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, ['challenge' => 'abc'], $this->now);

        $first = self::challenges()->consume($issued->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $this->now);

        self::assertSame(['challenge' => 'abc'], $first instanceof PasskeyChallenge ? $first->options : null);
        self::assertSame(ChallengeRefusal::USED, self::challenges()->consume($issued->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $this->now));

        $stored = PasskeyChallenge::query()->sole();

        self::assertTrue($stored->consumed_at?->equalTo($this->now));
    }

    /**
     * An expired challenge is told apart from a used one from the second of its
     * expiry.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnExpiredChallengeIsToldApartFromAUsedOne(): void
    {
        $identity = $this->seedIdentity();
        $expired  = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, [], $this->now);
        $used     = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, [], $this->now);
        $live     = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, [], $this->now);
        $later    = $this->now->addSeconds(300);

        $rp = self::rp('api');

        self::assertInstanceOf(PasskeyChallenge::class, self::challenges()->consume($used->challengeId, ChallengePurpose::REGISTER, $rp, $identity, $this->now));
        self::assertInstanceOf(PasskeyChallenge::class, self::challenges()->consume($live->challengeId, ChallengePurpose::REGISTER, $rp, $identity, $this->now->addSeconds(299)));
        self::assertSame(ChallengeRefusal::EXPIRED, self::challenges()->consume($expired->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $later));
        self::assertSame(ChallengeRefusal::EXPIRED, self::challenges()->consume($expired->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $later->addHour()));
        self::assertSame(ChallengeRefusal::USED, self::challenges()->consume($used->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $later));
        self::assertNull(PasskeyChallenge::query()->findOrFail($expired->challengeId)->consumed_at);
    }

    /**
     * An expired or used challenge answers `not found` to anyone but its own
     * ceremony and binding.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherBindingNeverLearnsAChallengesLifecycle(): void
    {
        $identity = $this->seedIdentity();
        $another  = $this->seedIdentity('grace@example.test');
        $binding  = new ProofBinding($identity, 'api', 'session-7', Purpose::STEP_UP);
        $other    = new ProofBinding($identity, 'api', 'session-8', Purpose::STEP_UP);
        $expired  = self::challenges()->issue(ChallengePurpose::FACTOR, self::rp('api'), $identity, [], $this->now, $binding);
        $used     = self::challenges()->issue(ChallengePurpose::FACTOR, self::rp('api'), $identity, [], $this->now, $binding);

        self::challenges()->consume($used->challengeId, ChallengePurpose::FACTOR, self::rp('api'), $identity, $this->now, $binding);

        $later = $this->now->addSeconds(300);

        $others = [
            [ChallengePurpose::FACTOR, 'api', $another, $binding],
            [ChallengePurpose::FACTOR, 'api', $identity, $other],
            [ChallengePurpose::FACTOR, 'admin', $identity, $binding],
            [ChallengePurpose::REGISTER, 'api', $identity, null],
            [ChallengePurpose::FACTOR, 'api', null, $binding],
        ];

        foreach ([$expired, $used] as $issued) {
            foreach ($others as [$purpose, $guard, $owner, $answered]) {
                self::assertNotFound($issued->challengeId, $purpose, $guard, $owner, $later, $answered);
            }
        }

        self::assertSame(ChallengeRefusal::EXPIRED, self::challenges()->consume($expired->challengeId, ChallengePurpose::FACTOR, self::rp('api'), $identity, $later, $binding));
        self::assertSame(ChallengeRefusal::USED, self::challenges()->consume($used->challengeId, ChallengePurpose::FACTOR, self::rp('api'), $identity, $later, $binding));
    }

    /**
     * A bound challenge is used up only by an answer for its binding or one
     * that names none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testABoundChallengeAnswersOnlyItsBinding(): void
    {
        $identity = $this->seedIdentity();
        $binding  = new ProofBinding($identity, 'api', 'session-7', Purpose::STEP_UP);
        $first    = self::challenges()->issue(ChallengePurpose::FACTOR, self::rp('api'), $identity, ['challenge' => 'abc'], $this->now, $binding);

        foreach ([new ProofBinding($identity, 'api', 'session-8', Purpose::STEP_UP), new ProofBinding($identity, 'api', 'session-7', Purpose::SIGN_IN)] as $other) {
            self::assertNotFound($first->challengeId, ChallengePurpose::FACTOR, 'api', $identity, $this->now, $other);
        }

        $consumed = self::challenges()->consume($first->challengeId, ChallengePurpose::FACTOR, self::rp('api'), $identity, $this->now, $binding);

        self::assertInstanceOf(PasskeyChallenge::class, $consumed);
        self::assertSame(['session-7', 'step_up'], [$consumed->session_id, $consumed->binding_purpose]);

        $read = PasskeyChallenges::bindingOf($consumed, $identity);

        self::assertNotNull($read);
        self::assertSame([$identity, 'api', 'session-7', Purpose::STEP_UP], [$read->identity, $read->application, $read->sessionId, $read->purpose]);

        $second = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, ['challenge' => 'def'], $this->now, $binding);

        self::assertNotNull(self::challenges()->consume($second->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $this->now));

        $unbound = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, ['challenge' => 'ghi'], $this->now);
        $stored  = PasskeyChallenge::query()->findOrFail($unbound->challengeId);

        self::assertSame([null, null], [$stored->session_id, $stored->binding_purpose]);
        self::assertNull(PasskeyChallenges::bindingOf($stored, $identity));
        self::assertNotFound($unbound->challengeId, ChallengePurpose::REGISTER, 'api', $identity, $this->now, $binding);
    }

    /**
     * A usernameless challenge is used up by an answer that names no owner.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAUsernamelessChallengeIsUsedUpWithoutAnOwner(): void
    {
        $issued = self::challenges()->issue(ChallengePurpose::SIGN_IN, self::rp('api'), null, ['challenge' => 'abc'], $this->now);

        $consumed = self::challenges()->consume($issued->challengeId, ChallengePurpose::SIGN_IN, self::rp('api'), null, $this->now);

        self::assertInstanceOf(PasskeyChallenge::class, $consumed);
        self::assertSame(['challenge' => 'abc'], $consumed->options);
    }

    /**
     * Rows of `[purpose, guard, owner, seconds later, id]`: answers that do not
     * match the identity's registration challenge of `api`.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Passkeys\Enums\ChallengePurpose, 1: string, 2: string, 3: int, 4: ?string}>
     */
    public static function provideMismatchedAnswers(): iterable
    {
        yield from [
            'another ceremony'     => [ChallengePurpose::FACTOR, 'api', 'identity', 0, null],
            'another guard'        => [ChallengePurpose::REGISTER, 'admin', 'identity', 0, null],
            'no owner'             => [ChallengePurpose::REGISTER, 'api', 'none', 0, null],
            'another owner'        => [ChallengePurpose::REGISTER, 'api', 'another', 0, null],
            'another owner class'  => [ChallengePurpose::REGISTER, 'api', 'member', 0, null],
            'an unknown challenge' => [ChallengePurpose::REGISTER, 'api', 'identity', 0, '0192f6b2-0000-7000-8000-000000000001'],
        ];
    }

    /**
     * An answer for another ceremony, guard or owner gets `not found` and
     * leaves the challenge for its own answer.
     *
     * @param  \SineMacula\Laravel\Authentication\Passkeys\Enums\ChallengePurpose  $purpose
     * @param  string  $guard
     * @param  string  $owner
     * @param  int  $later
     * @param  ?string  $id
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideMismatchedAnswers')]
    public function testAnAnswerThatDoesNotMatchGetsNothing(ChallengePurpose $purpose, string $guard, string $owner, int $later, ?string $id): void
    {
        $identity = $this->seedIdentity();
        $issued   = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, ['challenge' => 'abc'], $this->now);
        $answerer = match ($owner) {
            'identity' => $identity,
            'another'  => $this->seedIdentity('grace@example.test'),
            'member'   => $this->seedMember()[0],
            default    => null,
        };

        self::assertNotFound($id ?? $issued->challengeId, $purpose, $guard, $answerer, $this->now->addSeconds($later));
        self::assertSame(1, PasskeyChallenge::query()->whereNull('consumed_at')->count());

        $own = self::challenges()->consume($issued->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $this->now);

        self::assertSame(['challenge' => 'abc'], $own instanceof PasskeyChallenge ? $own->options : null);
    }

    /**
     * An id that names no challenge is answered after one read, with nothing
     * deleted.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnknownChallengeCostsOneRead(): void
    {
        $queries = [];

        DB::listen(static function (QueryExecuted $query) use (&$queries): void {
            $queries[] = $query->sql;
        });

        self::assertNotFound('0192f6b2-0000-7000-8000-000000000001', ChallengePurpose::SIGN_IN, 'api', null, $this->now);
        self::assertCount(1, $queries);
        self::assertStringStartsWith('select', $queries[0]);
    }

    /**
     * A challenge issued for a relying party the guard no longer has gets
     * nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChallengeOfAnotherRelyingPartyGetsNothing(): void
    {
        $issued = self::challenges()->issue(ChallengePurpose::SIGN_IN, self::rp('api'), null, [], $this->now);

        config()->set('auth.guards.api.passkeys', ['id' => 'app.example.test']);

        self::assertSame(ChallengeRefusal::NOT_FOUND, self::challenges()->consume($issued->challengeId, ChallengePurpose::SIGN_IN, self::rp('api'), null, $this->now));
        self::assertSame(1, PasskeyChallenge::query()->count());
    }

    /**
     * An id that is not a UUID names no challenge, and no query is made for it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnIdThatIsNotAUuidIsRefusedWithoutAQuery(): void
    {
        $queries = 0;

        DB::listen(static function (QueryExecuted $query) use (&$queries): void {
            $queries++;
        });

        self::assertSame(ChallengeRefusal::NOT_FOUND, self::challenges()->consume('challenge', ChallengePurpose::SIGN_IN, self::rp('api'), null, $this->now));
        self::assertSame(0, $queries);
    }

    /**
     * Rows of `[lifetime, seconds]`: lifetimes accepted, as an integer or a
     * digit string, and the default when none is configured.
     *
     * @return iterable<string, array{0: mixed, 1: int}>
     */
    public static function provideLifetimes(): iterable
    {
        yield from [
            'the shortest'   => [30, 30],
            'the longest'    => ['600', 600],
            'a digit string' => ['120', 120],
        ];
    }

    /**
     * A challenge lives the configured lifetime.
     *
     * @param  mixed  $lifetime
     * @param  int  $seconds
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideLifetimes')]
    public function testAChallengeLivesTheConfiguredLifetime(mixed $lifetime, int $seconds): void
    {
        config()->set('authentication.passkeys.challenge_ttl_seconds', $lifetime);

        self::assertSame($seconds, self::challenges()->ttlSeconds());
        self::assertTrue(self::challenges()->issue(ChallengePurpose::SIGN_IN, self::rp('api'), null, [], $this->now)->expiresAt->equalTo($this->now->addSeconds($seconds)));
    }

    /**
     * A deadline cuts the lifetime short to the whole seconds before it, and
     * one already passed is the gate's mistake.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADeadlineCutsTheLifetimeShort(): void
    {
        $challenges = self::challenges();

        self::assertSame(300, $challenges->ttlSecondsUntil($this->now, null));
        self::assertSame(300, $challenges->ttlSecondsUntil($this->now, $this->now->addMinutes(10)));
        self::assertSame(45, $challenges->ttlSecondsUntil($this->now, $this->now->addSeconds(45)->addMilliseconds(900)));
        self::assertSame(1, $challenges->ttlSecondsUntil($this->now, $this->now->addSecond()));
        self::assertSame(1, $challenges->ttlSecondsUntil($this->now->addMilliseconds(900), $this->now->addSeconds(2)->addMilliseconds(100)));
        self::assertTrue($challenges->issue(ChallengePurpose::REGISTER, self::rp('api'), null, [], $this->now, ttlSeconds: 45)->expiresAt->equalTo($this->now->addSeconds(45)));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('A passkey factor gate answered a registration deadline that has passed.');

        $challenges->ttlSecondsUntil($this->now, $this->now->addMilliseconds(900));
    }

    /**
     * Without a configured lifetime, a challenge lives five minutes.
     *
     * @return void
     */
    public function testTheDefaultLifetimeIsFiveMinutes(): void
    {
        config()->set('authentication.passkeys', []);

        self::assertSame(300, self::challenges()->ttlSeconds());
    }

    /**
     * Rows of `[lifetime]`: lifetimes refused.
     *
     * @return iterable<string, array{0: mixed}>
     */
    public static function provideInvalidLifetimes(): iterable
    {
        yield from [
            'too short'       => [29],
            'too long'        => [601],
            'zero'            => [0],
            'negative'        => [-300],
            'a float'         => [300.0],
            'a word'          => ['five minutes'],
            'a padded string' => [' 300'],
            'a leading zero'  => ['0300'],
            'too many digits' => ['1000000'],
            'trailing text'   => ['300s'],
            'a trailing line' => ["300\n"],
            'null'            => [null],
        ];
    }

    /**
     * A lifetime out of range or of another type fails closed before anything
     * is stored.
     *
     * @param  mixed  $lifetime
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideInvalidLifetimes')]
    public function testAnInvalidLifetimeFailsClosed(mixed $lifetime): void
    {
        config()->set('authentication.passkeys.challenge_ttl_seconds', $lifetime);

        try {
            self::challenges()->issue(ChallengePurpose::SIGN_IN, self::rp('api'), null, [], $this->now);

            self::fail('Expected the lifetime to be refused.');
        } catch (\InvalidArgumentException $exception) {
            self::assertSame('authentication.passkeys.challenge_ttl_seconds must be an integer from 30 to 600.', $exception->getMessage());
        }

        self::assertSame(0, PasskeyChallenge::query()->count());
    }

    /**
     * An identity whose key only collates equal to the owner's cannot answer
     * its registration challenge.
     *
     * @param  string  $folded
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideFoldedKeys')]
    public function testAnotherKeyTheCollationCountsAsEqualCannotAnswerARegistrationChallenge(string $folded): void
    {
        self::foldColumns('passkey_challenges', ['authenticatable_type', 'authenticatable_id'], nullable: true);

        $owner    = self::namedIdentity(self::NAMED);
        $passkeys = Auth::passkeys('api');
        $options  = $passkeys->registrationOptions($owner, self::USER_NAME, self::requestClient());
        $answer   = $this->authenticator()->create($options->options);

        self::assertColumnFolds('passkey_challenges', 'authenticatable_id', $folded);

        Event::fake([PasskeyAdded::class]);

        self::assertSame(
            PasskeyRegistrationStatus::CHALLENGE_INVALID,
            $passkeys->register(self::namedIdentity($folded), $options->challengeId, $answer, self::requestClient())->status,
        );
        self::assertSame(1, DB::table('passkey_challenges')->count());
        self::assertSame(0, DB::table('passkeys')->count());

        Event::assertNotDispatched(PasskeyAdded::class);

        self::assertTrue($passkeys->register($owner, $options->challengeId, $answer, self::requestClient())->isRegistered());
        self::assertSame(self::NAMED, DB::table('passkeys')->value('authenticatable_id'));
    }

    /**
     * An identity whose key only collates equal to the owner's cannot answer
     * its factor challenge.
     *
     * @param  string  $folded
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideFoldedKeys')]
    public function testAnotherKeyTheCollationCountsAsEqualCannotAnswerAFactorChallenge(string $folded): void
    {
        self::foldColumns('passkey_challenges', ['authenticatable_type', 'authenticatable_id'], nullable: true);

        $owner = self::namedIdentity(self::NAMED);

        $this->registerPasskey($owner);

        DB::table('passkey_challenges')->delete();

        $passkeys = Auth::passkeys('api');
        $options  = self::factorCeremony($passkeys, $owner);
        $answer   = $this->authenticator()->get($options->options);

        self::assertColumnFolds('passkey_challenges', 'authenticatable_id', $folded);

        Event::fake([PasskeyUsed::class]);

        $other = self::namedIdentity($folded);

        self::assertSame(
            FailureReason::PASSKEY_CHALLENGE_INVALID,
            $passkeys->verifyFactor($other, self::factorBinding($other), $options->challengeId, $answer, self::requestClient())->reason,
        );
        self::assertSame(1, DB::table('passkey_challenges')->count());

        Event::assertNotDispatched(PasskeyUsed::class);

        self::assertTrue($passkeys->verifyFactor($owner, self::factorBinding($owner), $options->challengeId, $answer, self::requestClient())->isVerified());
    }

    /**
     * Rows of `[column, recorded]`: a recorded value that differs from the
     * answer's only in case.
     *
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function provideLookAlikeRecords(): iterable
    {
        yield from [
            'the ceremony'       => ['purpose', 'REGISTER'],
            'the guard'          => ['guard', 'API'],
            'the relying party'  => ['rp_id', 'EXAMPLE.TEST'],
            'the owner\'s class' => ['authenticatable_type', strtolower(IntegrationIdentity::class)],
        ];
    }

    /**
     * A challenge recording a value that differs from the answer's only in case
     * gets nothing.
     *
     * @param  string  $column
     * @param  string  $recorded
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideLookAlikeRecords')]
    public function testAChallengeRecordingALookAlikeGetsNothing(string $column, string $recorded): void
    {
        self::foldColumns('passkey_challenges', [$column], $column === 'authenticatable_type');

        $identity = $this->seedIdentity();
        $issued   = self::challenges()->issue(ChallengePurpose::REGISTER, self::rp('api'), $identity, ['challenge' => 'abc'], $this->now);
        $answered = PasskeyChallenge::query()->sole()->getAttribute($column);

        DB::table('passkey_challenges')->update([$column => $recorded]);

        self::assertIsString($answered);
        self::assertColumnFolds('passkey_challenges', $column, $answered);
        self::assertSame(ChallengeRefusal::NOT_FOUND, self::challenges()->consume($issued->challengeId, ChallengePurpose::REGISTER, self::rp('api'), $identity, $this->now));
        self::assertSame(1, PasskeyChallenge::query()->count());
    }

    /**
     * A guard whose name differs only in case cannot answer a registration
     * challenge.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testALookAlikeGuardCannotAnswerARegistrationChallenge(): void
    {
        self::addLookAlikeGuard();

        $identity = $this->seedIdentity();
        $options  = Auth::passkeys('api')->registrationOptions($identity, self::USER_NAME, self::requestClient());
        $answer   = $this->authenticator()->create($options->options);

        self::assertColumnFolds('passkey_challenges', 'guard', 'API');

        Event::fake([PasskeyAdded::class]);

        self::assertSame(PasskeyRegistrationStatus::CHALLENGE_INVALID, Auth::passkeys('API')->register($identity, $options->challengeId, $answer, self::requestClient())->status);
        self::assertSame(1, DB::table('passkey_challenges')->count());
        self::assertSame(0, DB::table('passkeys')->count());

        Event::assertNotDispatched(PasskeyAdded::class);

        self::assertTrue(Auth::passkeys('api')->register($identity, $options->challengeId, $answer, self::requestClient())->isRegistered());
    }

    /**
     * A guard whose name differs only in case cannot answer a sign-in
     * challenge.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testALookAlikeGuardCannotAnswerASignInChallenge(): void
    {
        self::addLookAlikeGuard();

        $this->registerPasskey($this->seedIdentity());

        DB::table('passkey_challenges')->delete();

        $options = $this->signInOptions();
        $input   = ['challenge' => $options->challengeId, 'credential' => $this->authenticator()->get($options->options)];

        self::assertColumnFolds('passkey_challenges', 'guard', 'API');

        Event::fake([PasskeyUsed::class]);

        self::assertSame(FailureReason::PASSKEY_CHALLENGE_INVALID, $this->sessions('API')->signIn('passkey', $input, self::requestContext())->reason);
        self::assertSame(1, DB::table('passkey_challenges')->count());
        self::assertSame(0, Passkey::query()->sole()->sign_count);

        Event::assertNotDispatched(PasskeyUsed::class);

        self::assertTrue($this->sessions()->signIn('passkey', $input, self::requestContext())->isSignedIn());
    }

    /**
     * A guard whose name differs only in case cannot answer a factor challenge.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testALookAlikeGuardCannotAnswerAFactorChallenge(): void
    {
        self::addLookAlikeGuard();

        $identity = $this->seedIdentity();

        $this->registerPasskey($identity);

        DB::table('passkey_challenges')->delete();

        $options = self::factorCeremony(Auth::passkeys('api'), $identity);
        $answer  = $this->authenticator()->get($options->options);

        self::assertColumnFolds('passkey_challenges', 'guard', 'API');

        Event::fake([PasskeyUsed::class]);

        self::assertSame(FailureReason::PASSKEY_CHALLENGE_INVALID, self::verifyPasskeyFactor($identity, $options->challengeId, $answer, 'API')->reason);
        self::assertSame(1, DB::table('passkey_challenges')->count());

        Event::assertNotDispatched(PasskeyUsed::class);

        self::assertTrue(Auth::passkeys('api')->verifyFactor($identity, self::factorBinding($identity), $options->challengeId, $answer, self::requestClient())->isVerified());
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
     * Put the guard column under the engine's folding collation and configure
     * `API` as `api` is.
     *
     * @return void
     */
    private static function addLookAlikeGuard(): void
    {
        self::foldColumns('passkey_challenges', ['guard']);

        config()->set('auth.guards.API', config('auth.guards.api'));
    }

    /**
     * Assert that consuming the challenge for the guard, owner and binding
     * answers `not found`.
     *
     * @param  string  $id
     * @param  \SineMacula\Laravel\Authentication\Passkeys\Enums\ChallengePurpose  $purpose
     * @param  string  $guard
     * @param  (\Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Authentication\Contracts\Identity)|null  $owner
     * @param  \Carbon\CarbonImmutable  $now
     * @param  ?\SineMacula\Laravel\Authentication\Proofs\ProofBinding  $binding
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private static function assertNotFound(
        string $id,
        ChallengePurpose $purpose,
        string $guard,
        (Identity&Model)|null $owner,
        CarbonImmutable $now,
        ?ProofBinding $binding = null,
    ): void {
        self::assertSame(ChallengeRefusal::NOT_FOUND, self::challenges()->consume($id, $purpose, self::rp($guard), $owner, $now, $binding));
    }

    /**
     * The challenge store over the current configuration.
     *
     * @return \SineMacula\Laravel\Authentication\Passkeys\PasskeyChallenges
     */
    private static function challenges(): PasskeyChallenges
    {
        return new PasskeyChallenges(app(ConfigRepository::class));
    }

    /**
     * The guard's relying party.
     *
     * @param  string  $guard
     * @return \SineMacula\Laravel\Authentication\Passkeys\RelyingParty
     */
    private static function rp(string $guard): RelyingParty
    {
        return RelyingParty::forGuard($guard, app(ConfigRepository::class));
    }
}
