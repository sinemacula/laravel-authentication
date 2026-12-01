<?php

declare(strict_types = 1);

namespace Tests\Feature\Proofs;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Models\Session;
use SineMacula\Laravel\Authentication\Proofs\Enums\ChannelKind;
use SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind;
use SineMacula\Laravel\Authentication\Proofs\Enums\Purpose;
use SineMacula\Laravel\Authentication\Proofs\Evaluation;
use SineMacula\Laravel\Authentication\Proofs\ProofAcceptance;
use Tests\Concerns\InteractsWithProofs;
use Tests\Integration\Fixtures\ActivatableTenantMember;
use Tests\Integration\Fixtures\IntegrationIdentity;
use Tests\TestCase;

/**
 * Tests of which proofs a pending session takes as the further factor it waits
 * for.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ProofAcceptance::class)]
final class ProofAcceptanceTest extends TestCase
{
    use InteractsWithProofs;

    /** @var string The pending session's key. */
    private const string SESSION = '0190e1a4-0000-7000-8000-0000000000aa';

    /**
     * Rows of `[kind, purpose]` a pending session takes.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind, 1: \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose}>
     */
    public static function provideTakenProofs(): iterable
    {
        yield 'a further factor for the sign-in' => [ProofKind::ADDITIONAL_FACTOR, Purpose::SIGN_IN];
        yield 'a recovery code for the sign-in' => [ProofKind::RECOVERY_CODE, Purpose::SIGN_IN];
        yield 'the factor confirming a bootstrap enrolment' => [ProofKind::ADDITIONAL_FACTOR, Purpose::ENROLLMENT];
    }

    /**
     * An accepted proof made for the pending session by its owner within the
     * window, both ends included, is taken.
     *
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind  $kind
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose  $purpose
     * @return void
     */
    #[DataProvider('provideTakenProofs')]
    public function testTakesAProofMadeForThePendingSession(ProofKind $kind, Purpose $purpose): void
    {
        $identity = self::identity();
        $since    = CarbonImmutable::parse('2026-04-06 12:00:00');
        $now      = $since->addMinute();

        foreach ([$since, $now] as $at) {
            self::assertNull(ProofAcceptance::forPendingSession(
                self::adapterProof($identity, 'api', self::SESSION, $purpose, $kind, $at),
                self::pendingSession($identity),
                'api',
                $since,
                $now,
            ));
        }
    }

    /**
     * Rows of `[changes, reason]` that make the pending session refuse a proof.
     *
     * @return iterable<string, array{0: array<string, mixed>, 1: \SineMacula\Laravel\Authentication\Events\Enums\FailureReason}>
     */
    public static function provideRefusedProofs(): iterable
    {
        $invalid = FailureReason::PROOF_INVALID;
        $binding = FailureReason::PROOF_BINDING_MISMATCH;

        yield 'a first factor' => [['kind' => ProofKind::FIRST_FACTOR], $invalid];
        yield 'an external reauthentication' => [['kind' => ProofKind::EXTERNAL_REAUTHENTICATION], $invalid];
        yield 'a step-up' => [['purpose' => Purpose::STEP_UP], $invalid];
        yield 'a reauthentication' => [['purpose' => Purpose::REAUTHENTICATE], $invalid];
        yield 'a recovery code for an enrolment' => [['kind' => ProofKind::RECOVERY_CODE, 'purpose' => Purpose::ENROLLMENT], $invalid];
        yield 'not accepted' => [['evaluation' => new Evaluation(false, true)], $invalid];
        yield 'the recovery channel' => [['channel' => ChannelKind::RECOVERY], $invalid];
        yield 'made before the session waited' => [['at' => '2026-04-06 11:59:59'], $invalid];
        yield 'made after now' => [['at' => '2026-04-06 12:01:01'], $invalid];
        yield 'another identity' => [['identity' => 'other'], $binding];
        yield 'another model with the same key' => [['identity' => 'same key'], $binding];
        yield 'another application' => [['application' => 'admin'], $binding];
        yield 'another session' => [['session' => '0190e1a4-0000-7000-8000-0000000000bb'], $binding];
        yield 'not accepted, for another session' => [['evaluation' => new Evaluation(false, true), 'session' => '0190e1a4-0000-7000-8000-0000000000bb'], $invalid];
    }

    /**
     * A proof that is not valid for the pending session is invalid, one that
     * does not bind to it is a binding mismatch, and validity is judged first.
     *
     * @param  array<string, mixed>  $changes
     * @param  \SineMacula\Laravel\Authentication\Events\Enums\FailureReason  $reason
     * @return void
     */
    #[DataProvider('provideRefusedProofs')]
    public function testRefusesAProofNotMadeForThePendingSession(array $changes, FailureReason $reason): void
    {
        $identity    = self::identity();
        $made        = self::madeBy($changes['identity'] ?? null, $identity);
        $kind        = $changes['kind']        ?? ProofKind::ADDITIONAL_FACTOR;
        $purpose     = $changes['purpose']     ?? Purpose::SIGN_IN;
        $evaluation  = $changes['evaluation']  ?? new Evaluation(true, true);
        $application = $changes['application'] ?? 'api';
        $session     = $changes['session']     ?? self::SESSION;
        $at          = $changes['at']          ?? '2026-04-06 12:00:30';
        $channel     = $changes['channel']     ?? ChannelKind::AUTHENTICATOR_APP;

        self::assertInstanceOf(ProofKind::class, $kind);
        self::assertInstanceOf(Purpose::class, $purpose);
        self::assertInstanceOf(Evaluation::class, $evaluation);
        self::assertIsString($application);
        self::assertIsString($at);
        self::assertInstanceOf(ChannelKind::class, $channel);

        $proof = self::adapterProof($made, $application, $session, $purpose, $kind, CarbonImmutable::parse($at), $evaluation, channel: $channel);

        self::assertSame($reason, ProofAcceptance::forPendingSession(
            $proof,
            self::pendingSession($identity),
            'api',
            CarbonImmutable::parse('2026-04-06 12:00:00'),
            CarbonImmutable::parse('2026-04-06 12:01:00'),
        ));
    }

    /**
     * A step-up refuses a further factor over the recovery channel as invalid.
     *
     * @return void
     */
    public function testAStepUpRefusesTheRecoveryChannel(): void
    {
        $identity = self::identity();
        $since    = CarbonImmutable::parse('2026-04-06 12:00:00');

        $app      = self::adapterProof($identity, 'api', self::SESSION, Purpose::STEP_UP, at: $since->addSeconds(30));
        $recovery = self::adapterProof($identity, 'api', self::SESSION, Purpose::STEP_UP, at: $since->addSeconds(30), channel: ChannelKind::RECOVERY);

        self::assertNull(ProofAcceptance::forSession($app, self::pendingSession($identity), 'api', $since, $since->addMinute()));
        self::assertSame(FailureReason::PROOF_INVALID, ProofAcceptance::forSession($recovery, self::pendingSession($identity), 'api', $since, $since->addMinute()));

        $elsewhere = self::adapterProof($identity, 'admin', self::SESSION, Purpose::STEP_UP, at: $since->addSeconds(30), channel: ChannelKind::RECOVERY);

        self::assertSame(FailureReason::PROOF_INVALID, ProofAcceptance::forSession($elsewhere, self::pendingSession($identity), 'api', $since, $since->addMinute()));
    }

    /**
     * Rows of `[kind, purpose]` a step-up takes.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind, 1: \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose}>
     */
    public static function provideStepUpProofs(): iterable
    {
        yield 'a further factor for the step-up' => [ProofKind::ADDITIONAL_FACTOR, Purpose::STEP_UP];
        yield 'a recovery code for the step-up' => [ProofKind::RECOVERY_CODE, Purpose::STEP_UP];
        yield 'the factor confirming an enrolment' => [ProofKind::ADDITIONAL_FACTOR, Purpose::ENROLLMENT];
    }

    /**
     * A step-up takes a further factor made for it or confirming an enrolment.
     *
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind  $kind
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose  $purpose
     * @return void
     */
    #[DataProvider('provideStepUpProofs')]
    public function testAStepUpTakesAProofMadeForItOrAnEnrolment(ProofKind $kind, Purpose $purpose): void
    {
        self::assertNull(self::stepUp($kind, $purpose));
    }

    /**
     * Rows of `[kind, purpose]` a step-up refuses.
     *
     * @return iterable<string, array{0: \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind, 1: \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose}>
     */
    public static function provideRefusedStepUpProofs(): iterable
    {
        yield 'a recovery code for an enrolment' => [ProofKind::RECOVERY_CODE, Purpose::ENROLLMENT];
        yield 'a further factor for a sign-in' => [ProofKind::ADDITIONAL_FACTOR, Purpose::SIGN_IN];
        yield 'a further factor for a reauthentication' => [ProofKind::ADDITIONAL_FACTOR, Purpose::REAUTHENTICATE];
    }

    /**
     * A step-up refuses a proof made for another purpose as invalid.
     *
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind  $kind
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose  $purpose
     * @return void
     */
    #[DataProvider('provideRefusedStepUpProofs')]
    public function testAStepUpRefusesAProofMadeForAnotherPurpose(ProofKind $kind, Purpose $purpose): void
    {
        self::assertSame(FailureReason::PROOF_INVALID, self::stepUp($kind, $purpose));
    }

    /**
     * The identity a refused proof was made by.
     *
     * @param  mixed  $who
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @return \SineMacula\Laravel\Authentication\Contracts\Identity
     */
    private static function madeBy(mixed $who, Identity $identity): Identity
    {
        $made = match ($who) {
            'other'    => (new IntegrationIdentity)->forceFill(['id' => 8]),
            'same key' => (new ActivatableTenantMember)->forceFill(['id' => 7]),
            default    => $identity,
        };

        self::assertInstanceOf(Identity::class, $made);

        return $made;
    }

    /**
     * Why a step-up refuses a proof of the kind and purpose, made in its
     * window, or `null` when it takes it.
     *
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind  $kind
     * @param  \SineMacula\Laravel\Authentication\Proofs\Enums\Purpose  $purpose
     * @return ?\SineMacula\Laravel\Authentication\Events\Enums\FailureReason
     */
    private static function stepUp(ProofKind $kind, Purpose $purpose): ?FailureReason
    {
        $identity = self::identity();
        $since    = CarbonImmutable::parse('2026-04-06 12:00:00');
        $proof    = self::adapterProof($identity, 'api', self::SESSION, $purpose, $kind, $since->addSeconds(30));

        return ProofAcceptance::forSession($proof, self::pendingSession($identity), 'api', $since, $since->addMinute());
    }

    /**
     * An identity of the `api` guard, held in memory.
     *
     * @return \Tests\Integration\Fixtures\IntegrationIdentity
     */
    private static function identity(): IntegrationIdentity
    {
        return (new IntegrationIdentity)->forceFill(['id' => 7]);
    }

    /**
     * A pending session of the identity, held in memory under its key.
     *
     * @param  \Tests\Integration\Fixtures\IntegrationIdentity  $identity
     * @return \SineMacula\Laravel\Authentication\Models\Session
     */
    private static function pendingSession(IntegrationIdentity $identity): Session
    {
        return (new Session)->forceFill([
            'id'                   => self::SESSION,
            'status'               => 'pending',
            'authenticatable_type' => $identity->getMorphClass(),
            'authenticatable_id'   => '7',
        ]);
    }
}
