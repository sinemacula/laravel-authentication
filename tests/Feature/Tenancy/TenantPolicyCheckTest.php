<?php

declare(strict_types = 1);

namespace Tests\Feature\Tenancy;

use Carbon\CarbonImmutable;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authentication\Admission\Admitted;
use SineMacula\Laravel\Authentication\Contracts\AdditionalFactorPolicy;
use SineMacula\Laravel\Authentication\Contracts\ExternalEvidencePolicy;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Contracts\Principal;
use SineMacula\Laravel\Authentication\Contracts\RequirementCheck;
use SineMacula\Laravel\Authentication\Contracts\Session as SessionContract;
use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Contracts\TenantAuthenticationPolicy;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\External\ExternalEvidence;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Models\Session;
use SineMacula\Laravel\Authentication\Proofs\Enums\ProofKind;
use SineMacula\Laravel\Authentication\Proofs\Evaluation;
use SineMacula\Laravel\Authentication\Proofs\Provenance;
use SineMacula\Laravel\Authentication\Proofs\SessionProofs;
use SineMacula\Laravel\Authentication\Proofs\SignInProof;
use SineMacula\Laravel\Authentication\Requirements\Enums\RequirementKind;
use SineMacula\Laravel\Authentication\Requirements\MeetNoRequirement;
use SineMacula\Laravel\Authentication\Requirements\ProofSource;
use SineMacula\Laravel\Authentication\Requirements\Requirement;
use SineMacula\Laravel\Authentication\Requirements\RequirementPart;
use SineMacula\Laravel\Authentication\Sessions\Enums\SessionStatus;
use SineMacula\Laravel\Authentication\Tenancy\Enums\TenantPolicyStanding;
use SineMacula\Laravel\Authentication\Tenancy\SessionEvidence;
use SineMacula\Laravel\Authentication\Tenancy\TenantPolicyCheck;
use SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext;
use SineMacula\Laravel\Authentication\Tenancy\TenantPolicyVerdict;
use SineMacula\Laravel\Authentication\Tenancy\TenantRequirement;
use Tests\Concerns\InteractsWithExternalSignIns;
use Tests\Concerns\InteractsWithProofs;
use Tests\Concerns\InteractsWithSessions;
use Tests\Concerns\MarksSharedLocks;
use Tests\Fixtures\External\ScriptedEvidencePolicy;
use Tests\Fixtures\Proofs\UndescribedSignInProof;
use Tests\Fixtures\Tenancy\ProofJudgingRequirementCheck;
use Tests\Fixtures\Tenancy\ScriptedTenantAuthenticationPolicy;
use Tests\TestCase;

/**
 * Feature tests for judging a session or a sign-in's evidence against its
 * tenant's authentication policy.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(TenantPolicyCheck::class)]
#[CoversClass(SessionProofs::class)]
final class TenantPolicyCheckTest extends TestCase
{
    use InteractsWithExternalSignIns, InteractsWithProofs, InteractsWithSessions, MarksSharedLocks;

    /** @var \Tests\Fixtures\Tenancy\ScriptedTenantAuthenticationPolicy The policy the tenant answers with. */
    private ScriptedTenantAuthenticationPolicy $policy;

    /** @var \Tests\Fixtures\Tenancy\ProofJudgingRequirementCheck The check judging further factors. */
    private ProofJudgingRequirementCheck $check;

    /**
     * Create the tables and bind the scripted policy and check.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->createSessionTables();

        $this->policy = new ScriptedTenantAuthenticationPolicy;
        $this->check  = new ProofJudgingRequirementCheck;

        app()->instance(TenantAuthenticationPolicy::class, $this->policy);
        app()->instance(RequirementCheck::class, $this->check);
    }

    /**
     * Drop the tables.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        $this->dropSessionTables();

        parent::tearDown();
    }

    /**
     * A destination of no tenant has no policy: it is met, with no version, and
     * the policy is never asked.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADestinationOfNoTenantMeetsNoPolicy(): void
    {
        [$member, $membership] = $this->seedMember();

        $verdict = TenantPolicyCheck::check('members', new Admitted($member, $membership, null), null, null, CarbonImmutable::now());

        self::assertSame(TenantPolicyStanding::MET, $verdict->standing);
        self::assertNull($verdict->version);
        self::assertSame([], $this->policy->asked);
    }

    /**
     * An answer that asks for nothing is met without reading provenance or
     * proofs.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnAnswerAskingNothingIsMetWithoutReadingTheSession(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();

        $this->policy->requirement = new TenantRequirement('v7');

        $asked = count($this->policy->asked);

        DB::enableQueryLog();

        $verdict = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, CarbonImmutable::now());

        self::assertSame([], DB::getQueryLog());
        self::assertSame(TenantPolicyStanding::MET, $verdict->standing);
        self::assertSame('v7', $verdict->version);
        self::assertNull($verdict->firstFactor);

        $context = $this->policy->asked[$asked] ?? null;

        self::assertNotNull($context);

        self::assertSame('members', $context->application);
        self::assertSame($member, $context->identity);
        self::assertSame($membership, $context->principal);
        self::assertSame($tenant, $context->tenant);
        self::assertSame($session, $context->session);
    }

    /**
     * Named connections are met only by a session established through one of
     * them.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testConnectionsAreMetOnlyByASessionEstablishedThroughOne(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $password = $this->signedIn();
        $external = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-a'), self::asPrincipal($membership))->session?->record;

        self::assertNotNull($external);

        $standing = fn (?SessionContract $session): TenantPolicyStanding => TenantPolicyCheck::check(
            'members',
            new Admitted($member, $membership, $tenant),
            $session,
            null,
            CarbonImmutable::now(),
        )->standing;

        $this->policy->requirement = new TenantRequirement(connections: ['conn-a']);

        self::assertSame(TenantPolicyStanding::MET, $standing($external));
        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $standing($password));

        $this->policy->requirement = new TenantRequirement(factor: new Requirement(new RequirementPart), connections: ['conn-a']);

        $refused = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $password, null, CarbonImmutable::now());

        self::assertTrue($refused->factor->isEmpty());
        self::assertNull($refused->firstFactor);

        $this->policy->requirement = new TenantRequirement(connections: ['conn-a']);

        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $standing(null));

        $this->policy->requirement = new TenantRequirement(connections: []);

        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $standing($external));
    }

    /**
     * A first factor the policy does not accept is refused, at the answer's
     * version, while one it accepts is judged as before.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFirstFactorThePolicyDoesNotAcceptIsRefused(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $password = $this->signedIn();
        $external = $this->sessions('members')->signInExternally($this->linkedResult($member, 'x-idp'), self::asPrincipal($membership))->session?->record;

        self::assertNotNull($external);

        $verdict = fn (?SessionContract $session): TenantPolicyVerdict => TenantPolicyCheck::check(
            'members',
            new Admitted($member, $membership, $tenant),
            $session,
            null,
            CarbonImmutable::now(),
        );

        $this->policy->answer = static fn (TenantPolicyContext $context): TenantRequirement => new TenantRequirement(
            'v2',
            new Requirement(new RequirementPart),
            acceptsFirstFactor: $context->connectionId() !== 'x-idp',
        );

        $refused = $verdict($external);

        self::assertSame([TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED, 'v2'], [$refused->standing, $refused->version]);
        self::assertTrue($refused->factor->isEmpty());
        self::assertNull($refused->firstFactor);
        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $verdict($password)->standing);

        $this->policy->answer = null;

        self::assertSame(TenantPolicyStanding::MET, $verdict($external)->standing);
    }

    /**
     * Connections are judged before the first factor, so a session failing both
     * is `sso_required`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testConnectionsAreJudgedBeforeTheFirstFactor(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $now      = CarbonImmutable::now();
        $answered = new TenantRequirement('v4', connections: ['conn-a'], acceptsFirstFactor: false);
        $external = SessionEvidence::of(SignInProof::external('sso', new Provenance('conn-a'), $now));
        $password = SessionEvidence::of(UndescribedSignInProof::of('password', $now));

        $sso   = self::judged($answered, $tenant, $member, $membership, null, $now, new ProofSource($password));
        $first = self::judged($answered, $tenant, $member, $membership, null, $now, new ProofSource($external));

        self::assertSame([TenantPolicyStanding::SSO_REQUIRED, 'v4'], [$sso->standing, $sso->version]);
        self::assertSame([TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED, 'v4'], [$first->standing, $first->version]);
    }

    /**
     * A sign-in's own evidence decides the connection, without reading the
     * session.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASignInsEvidenceDecidesTheConnection(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $this->policy->requirement = new TenantRequirement(connections: ['conn-a']);

        $now      = CarbonImmutable::now();
        $external = SessionEvidence::of(SignInProof::external('sso', new Provenance('conn-a'), $now));
        $password = SessionEvidence::of(UndescribedSignInProof::of('password', $now));

        DB::enableQueryLog();

        $admitted = new Admitted($member, $membership, $tenant);

        self::assertTrue(TenantPolicyCheck::check('members', $admitted, null, null, $now, new ProofSource($external))->isMet());
        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, TenantPolicyCheck::check('members', $admitted, null, null, $now, new ProofSource($password))->standing);
        self::assertSame([], DB::getQueryLog());
    }

    /**
     * A requirement already answered is judged without asking the policy.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnAnsweredRequirementIsJudgedWithoutAskingThePolicy(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $now      = CarbonImmutable::now();
        $answered = new TenantRequirement('v3', connections: ['conn-a']);
        $external = SessionEvidence::of(SignInProof::external('sso', new Provenance('conn-a'), $now));
        $password = SessionEvidence::of(UndescribedSignInProof::of('password', $now));

        $this->policy->requirement = new TenantRequirement(connections: ['conn-b']);

        $met     = self::judged($answered, $tenant, $member, $membership, null, $now, new ProofSource($external));
        $refused = self::judged($answered, $tenant, $member, $membership, null, $now, new ProofSource($password));

        self::assertSame([TenantPolicyStanding::MET, 'v3'], [$met->standing, $met->version]);
        self::assertSame([TenantPolicyStanding::SSO_REQUIRED, 'v3'], [$refused->standing, $refused->version]);
    }

    /**
     * A further factor is met only when the bound check finds it met.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFurtherFactorIsMetOnlyAsTheCheckJudgesIt(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $now     = CarbonImmutable::now();

        $this->policy->requirement = new TenantRequirement('v2', new Requirement(new RequirementPart(600)));

        DB::enableQueryLog();

        $verdict = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now);
        $reads   = array_filter(DB::getQueryLog(), static fn (array $query): bool => preg_match('/[`"]kind[`"] = \?/', $query['query']) === 1);

        DB::disableQueryLog();

        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $verdict->standing);
        self::assertSame('v2', $verdict->version);
        self::assertSame($this->policy->requirement->factor, $verdict->factor);
        self::assertCount(1, $reads);

        $subject = $this->check->judged[0];

        self::assertSame($subject->firstFactor, $verdict->firstFactor);
        self::assertSame(ProofKind::FIRST_FACTOR, $subject->firstFactor->kind);
        self::assertSame($session, $subject->session);
        self::assertSame('members', $subject->application);

        self::recordProof($session, ProofKind::ADDITIONAL_FACTOR, $now, ['otp'], new Evaluation(true, true));

        $met = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now);

        self::assertTrue($met->isMet());
        self::assertTrue($met->factor->isEmpty());
        self::assertSame($this->check->judged[1]->firstFactor, $met->firstFactor);
        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), null, null, $now)->standing);

        app()->instance(RequirementCheck::class, new MeetNoRequirement);

        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now)->standing);
    }

    /**
     * A check under the session's lock reads the provenance and proofs current.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACheckUnderTheLockReadsTheProvenanceAndProofsCurrent(): void
    {
        self::markSharedLocks();

        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-a'), self::asPrincipal($membership))->session?->record;
        $now     = CarbonImmutable::now();

        self::assertNotNull($session);

        $this->policy->requirement = new TenantRequirement('v1', new Requirement(new RequirementPart), ['conn-a']);

        $admitted = new Admitted($member, $membership, $tenant);
        $checked  = static fn (ProofSource $source): TenantPolicyVerdict => TenantPolicyCheck::check('members', $admitted, $session, null, $now, $source);
        $judged   = fn (ProofSource $source): TenantPolicyVerdict => self::judged($this->policy->requirement, $tenant, $member, $membership, $session, $now, $source);
        $check    = static fn (ProofSource $source): array => self::proofReadLocks(static fn (): mixed => $checked($source));
        $judge    = static fn (ProofSource $source): array => self::proofReadLocks(static fn (): mixed => $judged($source));

        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $checked(new ProofSource(current: true))->standing);

        self::assertSame(array_fill(0, 4, self::takesSharedLocks()), $check(new ProofSource(current: true)));
        self::assertSame(array_fill(0, 4, self::takesSharedLocks()), $judge(new ProofSource(current: true)));
        self::assertSame(array_fill(0, 4, false), $check(new ProofSource));
        self::assertSame(array_fill(0, 4, false), self::proofReadLocks(static fn (): mixed => TenantPolicyCheck::check('members', $admitted, $session, null, $now)));

        $this->policy->requirement = new TenantRequirement('v2');

        self::assertSame([], $check(new ProofSource(current: true)));
    }

    /**
     * A sign-in's evidence is read in place of the session's stored proofs.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASignInsEvidenceIsReadOverTheSessionsProofs(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $now     = CarbonImmutable::now();

        self::recordProof($session, ProofKind::ADDITIONAL_FACTOR, $now, ['otp'], new Evaluation(true, true));

        $this->policy->requirement = new TenantRequirement(factor: new Requirement(new RequirementPart));

        self::assertTrue(TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now)->isMet());

        $evidence = SessionEvidence::of(UndescribedSignInProof::of('password', $now));

        $judged = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now, new ProofSource($evidence));

        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $judged->standing);
        self::assertSame([$evidence->firstFactor], $this->check->judged[1]->proofs());
    }

    /**
     * A tenant's further factor is met by evidence the evidence policy
     * accepted.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATenantsFurtherFactorIsMetByAcceptedEvidence(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $now      = CarbonImmutable::now();
        $accepted = new ExternalEvidence(['hwk'], 'phrh', $now);
        $evidence = SessionEvidence::of(SignInProof::external('sso', new Provenance('conn-a', evidence: $accepted), $now, new Evaluation(true, true)));

        $this->policy->requirement = new TenantRequirement('v4', new Requirement(multifactor: new RequirementPart), ['conn-a']);

        $judged = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), null, null, $now, new ProofSource($evidence));

        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $judged->standing);
        self::assertCount(1, $this->check->judged);

        $policy = new ScriptedEvidencePolicy([RequirementKind::MULTIFACTOR]);

        app()->instance(ExternalEvidencePolicy::class, $policy);

        $verdict = TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), null, null, $now, new ProofSource($evidence));

        self::assertSame([TenantPolicyStanding::MET, 'v4'], [$verdict->standing, $verdict->version]);
        self::assertSame($accepted, $policy->asked[0]['evidence']);
        self::assertSame([$tenant, 'conn-a'], [$policy->asked[0]['subject']->tenant, $policy->asked[0]['subject']->connectionId]);
        self::assertCount(1, $this->check->judged);
    }

    /**
     * What a tenant requires is the policy's answer, asked about the context
     * given.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRequirementIsThePolicysAnswerForTheSession(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();

        $this->policy->requirement = new TenantRequirement('v7', connections: ['conn-a']);

        $before      = count($this->policy->asked);
        $requirement = TenantPolicyCheck::requirementFor(new TenantPolicyContext('members', $member, $membership, $tenant, $session, null, static fn (): string => 'conn-a'));
        $asked       = array_slice($this->policy->asked, $before);

        self::assertSame($this->policy->requirement, $requirement);
        self::assertCount(1, $asked);
        self::assertSame('members', $asked[0]->application);
        self::assertSame($member, $asked[0]->identity);
        self::assertSame($membership, $asked[0]->principal);
        self::assertSame($tenant, $asked[0]->tenant);
        self::assertSame($session, $asked[0]->session);
        self::assertSame('conn-a', $asked[0]->connectionId());
    }

    /**
     * The policy is told the connection the session was established through.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testThePolicyIsToldTheConnectionTheSessionWasEstablishedThrough(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $active   = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-a'), self::asPrincipal($membership))->session?->record;
        $password = $this->signedIn();

        $factors = \Mockery::mock(AdditionalFactorPolicy::class);

        $factors->shouldReceive('requirementFor')->andReturn(new Requirement(new RequirementPart));
        app()->instance(AdditionalFactorPolicy::class, $factors);

        $pending = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-b', 'link-2'), self::asPrincipal($membership))->pending?->session;

        self::assertNotNull($active);
        self::assertNotNull($pending);

        $now      = CarbonImmutable::now();
        $evidence = new ProofSource(SessionEvidence::of(SignInProof::external('sso', new Provenance('conn-c'), $now)));
        $asked    = function (?SessionContract $session, ProofSource $source = new ProofSource) use ($member, $membership, $tenant, $now): ?string {
            $told = [];

            $this->policy->answer = static function (TenantPolicyContext $context) use (&$told): TenantRequirement {
                $told[] = $context->connectionId();

                return new TenantRequirement;
            };

            TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, $now, $source);

            return $told[0] ?? null;
        };

        self::assertSame('conn-a', $asked($active));
        self::assertSame('conn-b', $asked($pending));
        self::assertNull($asked($password));
        self::assertNull($asked(null));

        DB::enableQueryLog();

        self::assertSame('conn-c', $asked(null, $evidence));
        self::assertSame('conn-c', $asked($password, $evidence));
        self::assertSame([], DB::getQueryLog());
    }

    /**
     * The connection is read only when asked, and once.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheConnectionIsReadOnlyWhenAskedAndOnce(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-a'), self::asPrincipal($membership))->session?->record;

        self::assertNotNull($session);

        $provenanceReads = function () use ($member, $membership, $tenant, $session): int {
            $statements = self::statementsDuring(static function () use ($member, $membership, $tenant, $session): void {
                TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, CarbonImmutable::now());
            });

            return count(array_filter($statements, static fn (string $sql): bool => str_contains($sql, 'authentication_provenance')));
        };

        $this->policy->requirement = new TenantRequirement('v1');

        self::assertSame(0, $provenanceReads());

        $this->policy->requirement = new TenantRequirement('v1', connections: ['conn-a']);

        self::assertSame(1, $provenanceReads());

        $seen = [];

        $this->policy->answer = function (TenantPolicyContext $context) use (&$seen): TenantRequirement {
            $seen[] = [$context->connectionId(), $context->connectionId()];

            return $this->policy->requirement;
        };

        self::assertSame(1, $provenanceReads());
        self::assertSame([['conn-a', 'conn-a']], $seen);
    }

    /**
     * A kept context cannot read a connection it did not read after the check.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAKeptContextCannotReadTheConnectionAfterTheCheck(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->sessions('members')->signInExternally($this->linkedResult($member, 'conn-a'), self::asPrincipal($membership))->session?->record;

        self::assertNotNull($session);

        $kept = [];

        $this->policy->answer = function (TenantPolicyContext $context) use (&$kept): TenantRequirement {
            $kept[] = $context;

            if (count($kept) === 2) {
                $context->connectionId();
            }

            if (count($kept) === 3) {
                throw new \RuntimeException('The policy failed.');
            }

            return new TenantRequirement('v1');
        };

        $check = static fn () => TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, CarbonImmutable::now());

        $check();
        $check();

        try {
            $check();
            self::fail('Expected the policy to throw.');
        } catch (\RuntimeException) {
            // The failing policy is expected.
        }

        self::assertCount(3, $kept);

        $statements = self::statementsDuring(static function () use ($kept): void {
            self::assertSame('conn-a', $kept[1]->connectionId());

            foreach ([0, 2] as $index) {
                try {
                    $kept[$index]->connectionId();
                    self::fail('Expected the expired context to throw.');
                } catch (\LogicException) {
                    // An expired context is expected to refuse.
                }
            }
        });

        self::assertSame([], $statements);
    }

    /**
     * The check is a static utility that cannot be instantiated from outside.
     *
     * @return void
     */
    public function testConstructorIsPrivate(): void
    {
        $reflection  = new \ReflectionClass(TenantPolicyCheck::class);
        $constructor = $reflection->getConstructor();

        self::assertNotNull($constructor);
        self::assertTrue($constructor->isPrivate());

        $instance = $reflection->newInstanceWithoutConstructor();
        $constructor->invoke($instance);

        self::assertInstanceOf(TenantPolicyCheck::class, $instance);
    }

    /**
     * A session recorded at the very version answered is not judged again; one
     * recorded at another version, or at none, is.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASessionIsJudgedAgainUnlessItRecordsTheVersionAnswered(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $active  = static fn (): bool => false;
        $again   = static function (?string $recorded) use ($member, $membership, $tenant, $session, $active): ?TenantPolicyStanding {
            $session->setAttribute($session->getTenantPolicyVersionName(), $recorded);

            return TenantPolicyCheck::again('members', new Admitted($member, $membership, $tenant), $session, null, $active, CarbonImmutable::now())?->standing;
        };

        $this->policy->requirement = new TenantRequirement('v1', connections: ['conn-a']);

        self::assertNull($again('v1'));
        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $again('v0'));

        $this->policy->requirement = new TenantRequirement(connections: ['conn-a']);

        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $again(null));
    }

    /**
     * A pending session is judged again for its connection alone, an active one
     * for its further factor too.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPendingSessionIsJudgedAgainForItsConnectionAlone(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $again   = static fn (bool $pending): ?TenantPolicyVerdict => TenantPolicyCheck::again(
            'members',
            new Admitted($member, $membership, $tenant),
            $session,
            null,
            static fn (): bool => $pending,
            CarbonImmutable::now(),
        );

        $this->policy->requirement = new TenantRequirement('v1', new Requirement(new RequirementPart));

        $pending = $again(true);

        self::assertSame(TenantPolicyStanding::MET, $pending?->standing);
        self::assertSame('v1', $pending->version);
        self::assertSame(TenantPolicyStanding::FACTOR_REQUIRED, $again(false)?->standing);

        $this->policy->requirement = new TenantRequirement('v2', new Requirement(new RequirementPart), ['conn-a']);

        self::assertSame(TenantPolicyStanding::SSO_REQUIRED, $again(true)?->standing);

        $this->policy->requirement = new TenantRequirement('v3', new Requirement(new RequirementPart), acceptsFirstFactor: false);

        $refused = $again(true);

        self::assertNotNull($refused);
        self::assertSame([TenantPolicyStanding::FIRST_FACTOR_NOT_ACCEPTED, 'v3'], [$refused->standing, $refused->version]);
    }

    /**
     * Judging a session again reads its proofs and provenance current.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testJudgingASessionAgainReadsItsProofsCurrent(): void
    {
        self::markSharedLocks();

        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();

        $this->policy->requirement = new TenantRequirement('v1', new Requirement(new RequirementPart), ['conn-a', 'conn-b']);

        $active   = static fn (): bool => false;
        $admitted = new Admitted($member, $membership, $tenant);
        $locks    = self::proofReadLocks(static fn (): mixed => TenantPolicyCheck::again('members', $admitted, $session, null, $active, CarbonImmutable::now()));

        self::assertNotSame([], $locks);
        self::assertSame(array_fill(0, count($locks), self::takesSharedLocks()), $locks);
    }

    /**
     * Judging a session again tells the policy so, with the client given;
     * admitting a call does not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testThePolicyIsToldWhetherASessionIsJudgedAgain(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $asked   = count($this->policy->asked);
        $active  = static fn (): bool => false;
        $client  = new ClientContext('203.0.113.1', 'agent');

        TenantPolicyCheck::check('members', new Admitted($member, $membership, $tenant), $session, null, CarbonImmutable::now());
        TenantPolicyCheck::again('members', new Admitted($member, $membership, $tenant), $session, $client, $active, CarbonImmutable::now());

        $contexts = array_slice($this->policy->asked, $asked);

        self::assertSame([false, true], array_map(static fn (TenantPolicyContext $context): bool => $context->rejudging, $contexts));
        self::assertSame([null, $client], array_map(static fn (TenantPolicyContext $context): ?ClientContext => $context->client, $contexts));
    }

    /**
     * A session acting in no tenant has no policy to be judged against again.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASessionInNoTenantIsNotJudgedAgain(): void
    {
        [$member, $membership] = $this->seedMember();

        $session = $this->signedIn();
        $asked   = count($this->policy->asked);

        self::assertNull(TenantPolicyCheck::again('members', new Admitted($member, $membership, null), $session, null, static fn (): bool => false, CarbonImmutable::now()));
        self::assertCount($asked, $this->policy->asked);
    }

    /**
     * Judging a session again ends the context it asked the policy with.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testJudgingASessionAgainEndsItsContext(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session = $this->signedIn();
        $kept    = [];

        $this->policy->answer = static function (TenantPolicyContext $context) use (&$kept): TenantRequirement {
            $kept[] = $context;

            return new TenantRequirement('v1');
        };

        TenantPolicyCheck::again('members', new Admitted($member, $membership, $tenant), $session, null, static fn (): bool => false, CarbonImmutable::now());

        self::assertCount(1, $kept);

        $this->expectException(\LogicException::class);

        $kept[0]->connectionId();
    }

    /**
     * A committed session that falls short of the policy is refused for the
     * standing it falls short by; one recorded at the version answered, or
     * stored pending and lacking only a factor, is not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACommittedSessionsShortfallIsTheReasonItFallsShortBy(): void
    {
        [$member, $membership, $tenant] = $this->seedMember();

        $session   = $this->signedIn();
        $admitted  = new Admitted($member, $membership, $tenant);
        $client    = new ClientContext('203.0.113.1', 'agent');
        $shortfall = static fn (): ?FailureReason => TenantPolicyCheck::shortfall('members', $admitted, $session, $client, CarbonImmutable::now());

        $this->policy->requirement = new TenantRequirement('v1', connections: ['conn-a']);

        self::assertSame(FailureReason::SSO_REQUIRED, $shortfall());

        $this->policy->requirement = new TenantRequirement('v1', new Requirement(new RequirementPart));

        self::assertSame(FailureReason::ADDITIONAL_FACTOR_REQUIRED, $shortfall());

        Session::query()->whereKey($session->getKey())->update([$session->getStatusName() => SessionStatus::PENDING->value]);

        self::assertNull($shortfall());

        $this->policy->requirement = new TenantRequirement('v1', new Requirement(new RequirementPart), acceptsFirstFactor: false);

        self::assertSame(FailureReason::FIRST_FACTOR_NOT_ACCEPTED, $shortfall());

        $session->setAttribute($session->getTenantPolicyVersionName(), 'v1');

        $this->policy->requirement = new TenantRequirement('v1', connections: ['conn-a']);

        self::assertNull($shortfall());
    }

    /**
     * Register the session guards.
     *
     * @param  mixed  $app
     * @return void
     */
    #[\Override]
    protected function defineEnvironment(mixed $app): void
    {
        parent::defineEnvironment($app);

        assert($app instanceof Application);

        self::configureSessionGuards($app->make(ConfigRepository::class));
    }

    /**
     * Judge the answered requirement as `check()` does, against a context read
     * for the session and source given.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement  $requirement
     * @param  \SineMacula\Laravel\Authentication\Contracts\Tenant  $tenant
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Session  $session
     * @param  \Carbon\CarbonImmutable  $now
     * @param  \SineMacula\Laravel\Authentication\Requirements\ProofSource  $source
     * @return \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyVerdict
     *
     * @throws \Throwable
     */
    private static function judged(
        TenantRequirement $requirement,
        Tenant $tenant,
        Identity $identity,
        Principal $principal,
        ?SessionContract $session,
        CarbonImmutable $now,
        ProofSource $source,
    ): TenantPolicyVerdict {
        $context = new TenantPolicyContext('members', $identity, $principal, $tenant, $session, null, TenantPolicyCheck::connectionOf($session, $source));

        return TenantPolicyCheck::judge($requirement, $context, $now, $source);
    }

    /**
     * Sign the seeded member in with its password and return its session.
     *
     * @return \SineMacula\Laravel\Authentication\Models\Session
     *
     * @throws \Throwable
     */
    private function signedIn(): Session
    {
        $session = $this->sessions('members')->signIn('password', self::credentials('member@example.test'), self::requestContext())->session?->record;

        self::assertInstanceOf(Session::class, $session);

        return $session;
    }
}
