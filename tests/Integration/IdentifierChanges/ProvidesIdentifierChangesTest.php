<?php

declare(strict_types = 1);

namespace Tests\Integration\IdentifierChanges;

use Carbon\Carbon;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversTrait;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\Concerns\ProvidesIdentifierChanges;
use SineMacula\Laravel\Authentication\Concerns\ProvidesIdentifierVerification;
use Tests\Concerns\InteractsWithChangeableIdentities;
use Tests\Integration\Fixtures\ChangeableIdentity;
use Tests\TestCase;
use Tests\Unit\Stubs\StubChangeableModel;
use Tests\Unit\Stubs\StubVerifiableModel;

/**
 * Integration tests for the default identifier changes of an Eloquent identity.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversTrait(ProvidesIdentifierChanges::class)]
final class ProvidesIdentifierChangesTest extends TestCase
{
    use InteractsWithChangeableIdentities;

    /**
     * Create the identities table and freeze the clock.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow(Carbon::parse('2027-03-01 08:30:00'));

        self::createChangeableIdentitiesTable();
    }

    /**
     * Drop the identities table and release the clock.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        self::dropChangeableIdentitiesTable();
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * The trait brings the verification with it, and a verifying-only model
     * gets no public `replaceIdentifier()`.
     *
     * @return void
     */
    public function testOnlyTheChangesTraitCarriesTheReplacement(): void
    {
        self::assertContains(ProvidesIdentifierVerification::class, class_uses(ProvidesIdentifierChanges::class));
        self::assertFalse(method_exists(StubVerifiableModel::class, 'replaceIdentifier'));
    }

    /**
     * Replacing saves the identifier and its verification time through the
     * model under a lock.
     *
     * @return void
     */
    public function testReplacingSavesTheIdentifierAndItsVerificationThroughTheModelUnderALock(): void
    {
        $identity   = self::seedChangeable();
        $statements = $this->recordStatements();
        $events     = $this->recordModelEvents();
        $lock       = DB::connection()->getDriverName() === 'sqlite' ? '' : ' for update';

        Carbon::setTestNow(Carbon::parse('2027-03-01 09:00:00'));

        self::assertTrue($identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL));
        self::assertCount(4, $statements());
        self::assertSame('begin', $statements()[0]);
        self::assertStringStartsWith('select', $statements()[1]);
        self::assertStringEndsWith('limit 1' . $lock, $statements()[1]);
        self::assertStringStartsWith('update', $statements()[2]);
        self::assertSame('commit', $statements()[3]);

        $row = (array) DB::table('changeable_identities')->first();

        self::assertSame([self::NEW_EMAIL, '2027-03-01 09:00:00', '2027-03-01 09:00:00'], [$row['email'], $row['email_verified_at'], $row['updated_at']]);
        self::assertSame(self::NEW_EMAIL, $identity->email);
        self::assertSame('2027-03-01 09:00:00', $identity->email_verified_at?->format('Y-m-d H:i:s'));
        self::assertSame('2027-03-01 09:00:00', $identity->updated_at?->format('Y-m-d H:i:s'));
        self::assertTrue($identity->hasVerifiedIdentifier('email'));
        self::assertFalse($identity->isDirty());

        $expected = array_map(static fn (string $event): string => "eloquent.{$event}: " . ChangeableIdentity::class, ['retrieved', 'saving', 'updating', 'updated', 'saved']);

        self::assertSame($expected, $events());
    }

    /**
     * What a model event writes during the save reaches the instance, and the
     * instance's own unsaved changes are neither saved nor lost.
     *
     * @return void
     */
    public function testReplacingKeepsTheInstancesUnsavedChangesAndTakesTheEventsWrites(): void
    {
        $identity = self::seedChangeable();

        ChangeableIdentity::updating(static function (ChangeableIdentity $row): void {
            $row->password = 'bumped';
        });

        $identity->phone = self::PHONE;

        self::assertTrue($identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL));
        self::assertSame([self::NEW_EMAIL, 'bumped', null], array_values((array) DB::table('changeable_identities')->first(['email', 'password', 'phone'])));
        self::assertSame('bumped', $identity->password);
        self::assertSame(['phone'], array_keys($identity->getDirty()));
    }

    /**
     * An observer that clears the verification when the identifier changes
     * makes the replacement throw and roll back, rather than leave the new
     * identifier unverified.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnEventClearingTheVerificationThrows(): void
    {
        $identity = self::seedChangeable();

        ChangeableIdentity::updating(static function (ChangeableIdentity $row): void {
            if (!$row->isDirty('email')) {
                return;
            }

            $row->email_verified_at = null;
        });

        try {
            $identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL);
            self::fail('Expected the changed write to throw.');
        } catch (\LogicException $e) {
            self::assertSame('A model event changed the identifier of ' . ChangeableIdentity::class . ' as it was saved.', $e->getMessage());
        }

        self::assertSame(self::EMAIL, DB::table('changeable_identities')->value('email'));
        self::assertSame(self::EMAIL, $identity->email);
    }

    /**
     * A save a model event cancels throws and replaces nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASaveAModelEventCancelsThrows(): void
    {
        $identity = self::seedChangeable();

        ChangeableIdentity::saving(static fn (): bool => false);

        try {
            $identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL);
            self::fail('Expected the cancelled save to throw.');
        } catch (\LogicException $e) {
            self::assertSame('A model event cancelled saving the identifier of ' . ChangeableIdentity::class . '.', $e->getMessage());
        }

        self::assertSame(self::EMAIL, DB::table('changeable_identities')->value('email'));
        self::assertSame(self::EMAIL, $identity->email);
    }

    /**
     * Replacing writes nothing unless the stored identifier matches byte for
     * byte.
     *
     * @return void
     */
    public function testReplacingIsConditionalOnTheStoredIdentifier(): void
    {
        $identity = self::seedChangeable();

        self::assertFalse($identity->replaceIdentifier('email', 'someone@example.test', self::NEW_EMAIL));

        DB::table('changeable_identities')->update(['email' => 'ADA@example.test']);

        self::assertFalse($identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL));
        self::assertSame('ADA@example.test', DB::table('changeable_identities')->value('email'));
        self::assertSame(self::EMAIL, $identity->email);

        DB::table('changeable_identities')->delete();

        self::assertFalse($identity->replaceIdentifier('email', 'ADA@example.test', self::NEW_EMAIL));
    }

    /**
     * Without a current identifier, the row's column must hold none, `null` or
     * empty; one that holds an identifier is not replaced.
     *
     * @return void
     */
    public function testNoCurrentIdentifierMatchesOnlyAnEmptyColumn(): void
    {
        $identity = self::seedChangeable(self::EMAIL, null);

        self::assertTrue($identity->replaceIdentifier('phone', null, self::PHONE));
        self::assertSame(self::PHONE, DB::table('changeable_identities')->value('phone'));

        DB::table('changeable_identities')->update(['phone' => '']);

        self::assertTrue($identity->replaceIdentifier('phone', null, self::NEW_PHONE));
        self::assertSame(self::NEW_PHONE, DB::table('changeable_identities')->value('phone'));
        self::assertFalse($identity->replaceIdentifier('phone', null, self::PHONE));
        self::assertSame(self::NEW_PHONE, DB::table('changeable_identities')->value('phone'));
    }

    /**
     * An identifier changed between the decision to replace it and the write is
     * not replaced: the row the replacement reads again no longer holds it.
     *
     * @return void
     */
    public function testIdentifierChangedJustBeforeTheReplacementIsKept(): void
    {
        $identity = self::seedChangeable();

        $ran = false;

        DB::connection()->beforeExecuting(static function (string $query) use (&$ran): void {
            if ($ran || !str_starts_with(strtolower($query), 'select')) {
                return;
            }

            $ran = true;

            DB::connection()->getPdo()->exec('update changeable_identities set email = \'other@example.test\'');
        });

        self::assertFalse($identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL));
        self::assertSame('other@example.test', DB::table('changeable_identities')->value('email'));
    }

    /**
     * A replacement another identity holds violates the unique index: the
     * violation propagates, and the row keeps its identifier.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAUniqueIndexViolationPropagates(): void
    {
        $identity = self::seedChangeable();

        self::seedChangeable(self::NEW_EMAIL);

        try {
            $identity->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL);
            self::fail('Expected the unique index to refuse the replacement.');
        } catch (UniqueConstraintViolationException) {
            self::assertSame(self::EMAIL, DB::table('changeable_identities')->where('id', $identity->getKey())->value('email'));
            self::assertSame(self::EMAIL, $identity->email);
        }
    }

    /**
     * A model without timestamps gets no `updated_at`, and one that names its
     * verification column differently has that column written.
     *
     * @return void
     */
    public function testTimestampsAndTheVerificationColumnFollowTheModel(): void
    {
        DB::table('changeable_identities')->insert(['email' => self::EMAIL, 'updated_at' => '2026-01-01 00:00:00']);

        $model = new class extends StubChangeableModel {
            /** @var bool Whether the model keeps `created_at` and `updated_at`. */
            public $timestamps = false;

            /** @var string|null The table associated with the model. */
            protected $table = 'changeable_identities';

            /**
             * Column holding when the identifier was verified.
             *
             * @param  string  $type
             * @return string
             */
            #[\Override]
            protected function getVerifiedAtName(string $type): string
            {
                return 'phone_verified_at';
            }
        };

        $stored = $model->newQuery()->firstOrFail();

        self::assertTrue($stored->replaceIdentifier('email', self::EMAIL, self::NEW_EMAIL));

        $row = (array) DB::table('changeable_identities')->first();

        self::assertSame([self::NEW_EMAIL, null], [$row['email'], $row['email_verified_at']]);
        self::assertSame(['2027-03-01 08:30:00', '2026-01-01 00:00:00'], [$row['phone_verified_at'], $row['updated_at']]);
    }

    /**
     * A type that is not a valid identifier type is refused before the
     * identity's connection is reached.
     *
     * @return void
     */
    public function testAMalformedTypeIsRefusedBeforeAnyQuery(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Identifier type [users.email] must be');

        (new StubChangeableModel)->replaceIdentifier('users.email', null, 'new@example.test');
    }

    /**
     * Malformed identifier types.
     *
     * @return iterable<string, array{0: string}>
     */
    public static function provideMalformedTypes(): iterable
    {
        yield from [
            'upper case'       => ['Email'],
            'a column list'    => ['email, password'],
            'a qualified name' => ['users.email'],
        ];
    }

    /**
     * A type that is not a valid identifier type never reaches a column name.
     *
     * @param  string  $type
     * @return void
     */
    #[DataProvider('provideMalformedTypes')]
    public function testMalformedTypesAreRefused(string $type): void
    {
        $identity = self::seedChangeable();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("Identifier type [{$type}] must be");

        $identity->replaceIdentifier($type, self::EMAIL, self::NEW_EMAIL);
    }

    /**
     * Record the SQL run from now on.
     *
     * @return \Closure(): list<string>
     */
    private function recordStatements(): \Closure
    {
        $statements = [];

        DB::listen(static function (QueryExecuted $query) use (&$statements): void {
            $statements[] = $query->sql;
        });

        Event::listen(TransactionBeginning::class, static function () use (&$statements): void {
            $statements[] = 'begin';
        });

        Event::listen(TransactionCommitted::class, static function () use (&$statements): void {
            $statements[] = 'commit';
        });

        return static function () use (&$statements): array {
            return $statements;
        };
    }

    /**
     * Record the Eloquent model events dispatched from now on.
     *
     * @return \Closure(): list<string>
     */
    private function recordModelEvents(): \Closure
    {
        $events = [];

        Event::listen('eloquent.*', static function (string $event) use (&$events): void {
            $events[] = $event;
        });

        return static function () use (&$events): array {
            return $events;
        };
    }
}
