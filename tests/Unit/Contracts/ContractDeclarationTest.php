<?php

declare(strict_types = 1);

namespace Tests\Unit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable as LaravelAuthenticatable;
use Illuminate\Contracts\Auth\Guard as LaravelGuard;
use Illuminate\Contracts\Auth\UserProvider as LaravelUserProvider;
use Illuminate\Contracts\Database\Eloquent\Builder;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authentication\Contracts\AdditionalFactorPolicy;
use SineMacula\Laravel\Authentication\Contracts\ApplicationAccess;
use SineMacula\Laravel\Authentication\Contracts\ApplicationPolicy;
use SineMacula\Laravel\Authentication\Contracts\AttemptLimiter;
use SineMacula\Laravel\Authentication\Contracts\AuthenticationEvent;
use SineMacula\Laravel\Authentication\Contracts\CanBeActive;
use SineMacula\Laravel\Authentication\Contracts\ContextualGuard;
use SineMacula\Laravel\Authentication\Contracts\EloquentSession;
use SineMacula\Laravel\Authentication\Contracts\EloquentSessionOrigin;
use SineMacula\Laravel\Authentication\Contracts\EloquentSessionStanding;
use SineMacula\Laravel\Authentication\Contracts\ExternalIdentityLinks;
use SineMacula\Laravel\Authentication\Contracts\FreshnessPolicy;
use SineMacula\Laravel\Authentication\Contracts\HasPrincipals;
use SineMacula\Laravel\Authentication\Contracts\HasSessions;
use SineMacula\Laravel\Authentication\Contracts\HasTokensValidAfter;
use SineMacula\Laravel\Authentication\Contracts\HasVerifiableIdentifiers;
use SineMacula\Laravel\Authentication\Contracts\IdentifierNormalizer;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Contracts\IdentityProvider;
use SineMacula\Laravel\Authentication\Contracts\PasskeyFactorGate;
use SineMacula\Laravel\Authentication\Contracts\Principal;
use SineMacula\Laravel\Authentication\Contracts\ResolvesHintedPrincipal;
use SineMacula\Laravel\Authentication\Contracts\Session;
use SineMacula\Laravel\Authentication\Contracts\SessionStanding;
use SineMacula\Laravel\Authentication\Contracts\SignInMethod;
use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Contracts\TenantAccess;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;
use SineMacula\Laravel\Authentication\Events\EventContext;
use SineMacula\Laravel\Authentication\Guards\JwtGuard;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Proofs\ProofBinding;
use SineMacula\Laravel\Authentication\Secrets\Secret;

/**
 * Reflection tests for the package contracts; `#[CoversNothing]` as PHPUnit
 * cannot attribute coverage to an interface.
 *
 * @internal
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
#[CoversNothing]
final class ContractDeclarationTest extends TestCase
{
    /**
     * `IdentityProvider` extends Laravel's `UserProvider` so it drops into
     * `Auth::createUserProvider()`.
     *
     * @return void
     */
    public function testIdentityProviderExtendsLaravelUserProvider(): void
    {
        $reflection = new \ReflectionClass(IdentityProvider::class);

        self::assertTrue($reflection->isInterface());
        self::assertContains(LaravelUserProvider::class, $reflection->getInterfaceNames());
    }

    /**
     * `Identity` extends `Illuminate\Contracts\Auth\Authenticatable` so every
     * identity satisfies Laravel's framework typehints.
     *
     * @return void
     */
    public function testIdentityExtendsLaravelAuthenticatable(): void
    {
        $reflection = new \ReflectionClass(Identity::class);

        self::assertTrue($reflection->isInterface());
        self::assertContains(LaravelAuthenticatable::class, $reflection->getInterfaceNames());
    }

    /**
     * `Session` declares exactly the read surface the guards, services and
     * events depend on.
     *
     * @return void
     */
    public function testSessionContractDeclaresExactlyItsReadSurface(): void
    {
        self::assertSame([
            'getAbsoluteExpiresAt',
            'getGuard',
            'getIdleExpiresAt',
            'getLastUsedAt',
            'getPreviousRefreshKey',
            'getRefreshKey',
            'getRefreshRotatedAt',
            'getRevokedAt',
            'getRevokedReason',
            'getSessionIdentifier',
            'getSignInIdentifierType',
            'getSignInMethod',
            'getSignedInAt',
            'getSwitchedAt',
        ], self::declaredMethods(Session::class));
        self::assertContains(SessionStanding::class, (new \ReflectionClass(Session::class))->getInterfaceNames());
    }

    /**
     * `SessionStanding` declares exactly where a session stands.
     *
     * @return void
     */
    public function testSessionStandingDeclaresExactlyWhereASessionStands(): void
    {
        self::assertSame([
            'getPendingKey',
            'getPrincipalId',
            'getPrincipalType',
            'getRequires',
            'getStatus',
            'getTenantId',
            'getTenantPolicyVersion',
        ], self::declaredMethods(SessionStanding::class));
    }

    /**
     * `EloquentSession` extends the generic `Session` contract with the
     * relation and column-name accessors required by refresh persistence paths.
     *
     * @return void
     */
    public function testEloquentSessionExtendsSession(): void
    {
        self::assertContains(
            Session::class,
            (new \ReflectionClass(EloquentSession::class))->getInterfaceNames(),
        );
        self::assertContains(
            EloquentSessionOrigin::class,
            (new \ReflectionClass(EloquentSession::class))->getInterfaceNames(),
        );
        self::assertContains(
            EloquentSessionStanding::class,
            (new \ReflectionClass(EloquentSession::class))->getInterfaceNames(),
        );
    }

    /**
     * `EloquentSession` adds exactly the relations and column names the session
     * writes need.
     *
     * @return void
     */
    public function testEloquentSessionContractDeclaresExactlyItsPersistenceHooks(): void
    {
        self::assertSame([
            'authenticatable',
            'getAbsoluteExpiresAtName',
            'getGenerationName',
            'getIdleExpiresAtName',
            'getIssuanceSequenceName',
            'getLastUsedAtName',
            'getLastUsedIpName',
            'getLastUsedUserAgentName',
            'getPreviousRefreshKeyName',
            'getRefreshKeyName',
            'getRefreshRotatedAtName',
            'getRevokedAtName',
            'getRevokedReasonName',
            'getSignedInAtName',
            'getSwitchedAtName',
            'principal',
        ], self::declaredMethods(EloquentSession::class));
    }

    /**
     * `EloquentSessionOrigin` declares exactly the column names of what a
     * session started with, which the session service writes.
     *
     * @return void
     */
    public function testEloquentSessionOriginDeclaresExactlyTheOriginColumns(): void
    {
        self::assertSame([
            'getClientNameName',
            'getCreatedIpName',
            'getCreatedUserAgentName',
            'getGuardName',
            'getPlatformName',
            'getSignInIdentifierTypeName',
            'getSignInMethodName',
        ], self::declaredMethods(EloquentSessionOrigin::class));
    }

    /**
     * `EloquentSessionStanding` declares exactly the column names of where a
     * session stands.
     *
     * @return void
     */
    public function testEloquentSessionStandingDeclaresExactlyTheStandingColumns(): void
    {
        self::assertSame([
            'getAttemptWindowsName',
            'getPendingKeyName',
            'getRequiresName',
            'getStatusName',
            'getSupersedesRefreshKeyName',
            'getSupersedesSessionIdName',
            'getTenantIdName',
            'getTenantPolicyVersionName',
        ], self::declaredMethods(EloquentSessionStanding::class));
    }

    /**
     * `EloquentSession`'s relations return `MorphTo` and its column-name
     * accessors return strings.
     *
     * @return void
     */
    public function testEloquentSessionDeclaresExpectedReturnTypes(): void
    {
        foreach (['authenticatable', 'principal'] as $relation) {
            $relationReturn = (new \ReflectionMethod(EloquentSession::class, $relation))->getReturnType();
            self::assertInstanceOf(\ReflectionNamedType::class, $relationReturn);
            self::assertSame(MorphTo::class, $relationReturn->getName());
        }

        $persistence         = array_diff(self::declaredMethods(EloquentSession::class), ['authenticatable', 'principal']);
        $columnNameAccessors = [...$persistence, ...self::declaredMethods(EloquentSessionOrigin::class), ...self::declaredMethods(EloquentSessionStanding::class)];

        foreach ($columnNameAccessors as $method) {
            $returnType = (new \ReflectionMethod(EloquentSession::class, $method))->getReturnType();
            self::assertInstanceOf(\ReflectionNamedType::class, $returnType);
            self::assertSame('string', $returnType->getName());
        }
    }

    /**
     * Data provider listing the methods `Principal` must declare.
     *
     * @return \Generator<string, array{0: string}>
     */
    public static function providePrincipalContractMethods(): iterable
    {
        yield from [
            'getPrincipalIdentifier' => ['getPrincipalIdentifier'],
            'getIdentity'            => ['getIdentity'],
            'getTenant'              => ['getTenant'],
        ];
    }

    /**
     * `Principal` declares every method the contextual guards and default
     * resolver depend on.
     *
     * @param  string  $method
     * @return void
     */
    #[DataProvider('providePrincipalContractMethods')]
    public function testPrincipalContractDeclaresMethod(string $method): void
    {
        self::assertTrue(
            (new \ReflectionClass(Principal::class))->hasMethod($method),
            "Principal contract must declare {$method}().",
        );
    }

    /**
     * Activation is opt-in: `Principal` does not declare `isActive()`, the
     * `CanBeActive` capability does.
     *
     * @return void
     */
    public function testActivationIsDeclaredOnlyByTheCanBeActiveCapability(): void
    {
        self::assertFalse((new \ReflectionClass(Principal::class))->hasMethod('isActive'));
        self::assertTrue((new \ReflectionClass(CanBeActive::class))->hasMethod('isActive'));
    }

    /**
     * `Tenant` declares the identifier accessor used by the contextual
     * accessors.
     *
     * @return void
     */
    public function testTenantContractDeclaresGetTenantIdentifier(): void
    {
        self::assertTrue(
            (new \ReflectionClass(Tenant::class))->hasMethod('getTenantIdentifier'),
            'Tenant contract must declare getTenantIdentifier().',
        );
    }

    /**
     * `ApplicationPolicy` declares exactly the four questions the package asks
     * an application's settings.
     *
     * @return void
     */
    public function testApplicationPolicyDeclaresExactlyItsChecks(): void
    {
        $lifetimes = (new \ReflectionMethod(ApplicationPolicy::class, 'lifetimes'))->getParameters();
        $post      = new \ReflectionMethod(ApplicationPolicy::class, 'allowsClientSecretPost');

        self::assertSame(['admitIdentifier', 'allowsClientSecretPost', 'allowsMethod', 'lifetimes'], self::declaredMethods(ApplicationPolicy::class));
        self::assertCount(1, $lifetimes);
        self::assertSame('guard', $lifetimes[0]->getName());
        self::assertSame('string', (string) $lifetimes[0]->getType());
        self::assertSame(['guard'], array_map(static fn (\ReflectionParameter $parameter): string => $parameter->getName(), $post->getParameters()));
        self::assertSame('bool', (string) $post->getReturnType());
    }

    /**
     * The access contracts each declare one yes-or-no question, and the
     * resolver one lookup.
     *
     * @return void
     */
    public function testTheAccessContractsDeclareOneQuestionEach(): void
    {
        $mayActIn = (new \ReflectionMethod(TenantAccess::class, 'mayActIn'))->getParameters();
        $resolve  = (new \ReflectionMethod(TenantResolver::class, 'resolve'))->getParameters();

        self::assertSame(['mayUse'], self::declaredMethods(ApplicationAccess::class));
        self::assertSame(['mayActIn'], self::declaredMethods(TenantAccess::class));
        self::assertSame(['resolve'], self::declaredMethods(TenantResolver::class));
        self::assertSame('?' . Tenant::class, (string) $mayActIn[1]->getType());
        self::assertSame('string', (string) $resolve[0]->getType());
        self::assertSame('?' . Tenant::class, (string) (new \ReflectionMethod(TenantResolver::class, 'resolve'))->getReturnType());
    }

    /**
     * `AttemptLimiter` declares a reserve-and-release pair and a read-and-count
     * pair.
     *
     * @return void
     */
    public function testAttemptLimiterDeclaresExactlyItsTwoCountingModes(): void
    {
        self::assertSame(['acquire', 'blocked', 'recordFailure', 'release'], self::declaredMethods(AttemptLimiter::class));
    }

    /**
     * `HasVerifiableIdentifiers` declares the identifier verification methods,
     * and `Identity` declares none.
     *
     * @return void
     */
    public function testVerifiableIdentifiersAreACapabilityOfTheIdentity(): void
    {
        self::assertSame(
            ['getIdentifierForVerification', 'hasVerifiedIdentifier', 'holdingVerifiedIdentifier', 'markIdentifierAsVerified'],
            self::declaredMethods(HasVerifiableIdentifiers::class),
        );
        self::assertFalse((new \ReflectionClass(Identity::class))->hasMethod('hasVerifiedIdentifier'));
    }

    /**
     * `IdentifierNormalizer` declares only `normalize()`, which may refuse a
     * value by returning `null`.
     *
     * @return void
     */
    public function testIdentifierNormalizerDeclaresOnlyNormalize(): void
    {
        $method = new \ReflectionMethod(IdentifierNormalizer::class, 'normalize');

        self::assertSame(['normalize'], self::declaredMethods(IdentifierNormalizer::class));
        self::assertSame('?string', (string) $method->getReturnType());
    }

    /**
     * `HasSessions::sessions()` returns an Eloquent `Builder` contract.
     *
     * @return void
     */
    public function testHasSessionsDeclaresSessionsReturnType(): void
    {
        $reflection = new \ReflectionMethod(HasSessions::class, 'sessions');

        $returnType = $reflection->getReturnType();

        self::assertInstanceOf(\ReflectionNamedType::class, $returnType);
        self::assertSame(
            Builder::class,
            $returnType->getName(),
        );
    }

    /**
     * `HasPrincipals::principals()` returns an Eloquent `Builder` contract and
     * `resolveDefaultPrincipal()` a nullable `Principal`.
     *
     * @return void
     */
    public function testHasPrincipalsDeclaresReturnTypes(): void
    {
        $principalsReturn = (new \ReflectionMethod(HasPrincipals::class, 'principals'))->getReturnType();
        self::assertInstanceOf(\ReflectionNamedType::class, $principalsReturn);
        self::assertSame(
            Builder::class,
            $principalsReturn->getName(),
        );

        $resolveReturn = (new \ReflectionMethod(HasPrincipals::class, 'resolveDefaultPrincipal'))->getReturnType();
        self::assertInstanceOf(\ReflectionNamedType::class, $resolveReturn);
        self::assertTrue($resolveReturn->allowsNull());
        self::assertSame(Principal::class, $resolveReturn->getName());
    }

    /**
     * `ResolvesHintedPrincipal::resolveHintedPrincipal()` must return a
     * nullable `Principal`.
     *
     * @return void
     */
    public function testResolvesHintedPrincipalDeclaresReturnType(): void
    {
        $returnType = (new \ReflectionMethod(ResolvesHintedPrincipal::class, 'resolveHintedPrincipal'))->getReturnType();

        self::assertInstanceOf(\ReflectionNamedType::class, $returnType);
        self::assertTrue($returnType->allowsNull());
        self::assertSame(Principal::class, $returnType->getName());
    }

    /**
     * `JwtGuard` implements the package `ContextualGuard` interface so
     * typehints on the package facade and service locator resolve correctly.
     *
     * @return void
     */
    public function testJwtGuardImplementsContextualGuard(): void
    {
        self::assertTrue(
            (new \ReflectionClass(JwtGuard::class))->implementsInterface(ContextualGuard::class),
            'JwtGuard must implement ContextualGuard.',
        );
    }

    /**
     * `JwtGuard` implements Laravel's framework `Guard` contract so first-party
     * `Auth::guard()->user()` calls return a framework- compatible guard.
     *
     * @return void
     */
    public function testJwtGuardImplementsLaravelGuard(): void
    {
        self::assertTrue(
            (new \ReflectionClass(JwtGuard::class))->implementsInterface(LaravelGuard::class),
            'JwtGuard must implement Illuminate\Contracts\Auth\Guard.',
        );
    }

    /**
     * Data provider listing every method on Laravel's `Guard` contract.
     *
     * @return \Generator<string, array{0: string}>
     */
    public static function provideLaravelGuardMethods(): iterable
    {
        yield from [
            'check'    => ['check'],
            'guest'    => ['guest'],
            'user'     => ['user'],
            'id'       => ['id'],
            'validate' => ['validate'],
            'hasUser'  => ['hasUser'],
            'setUser'  => ['setUser'],
        ];
    }

    /**
     * The shipped guard declares every method of Laravel's `Guard` contract.
     *
     * @param  string  $method
     * @return void
     */
    #[DataProvider('provideLaravelGuardMethods')]
    public function testShippedGuardDeclaresLaravelGuardMethod(string $method): void
    {
        self::assertTrue(
            (new \ReflectionClass(JwtGuard::class))->hasMethod($method),
            "JwtGuard must declare {$method}().",
        );
    }

    /**
     * `SignInMethod` declares exactly what the session service asks of a
     * method.
     *
     * @return void
     */
    public function testSignInMethodDeclaresExactlyItsVerificationSurface(): void
    {
        self::assertSame(['authenticate', 'challenge', 'identifier', 'identifierType'], self::declaredMethods(SignInMethod::class));
    }

    /**
     * `AdditionalFactorPolicy` declares the one decision it makes.
     *
     * @return void
     */
    public function testAdditionalFactorPolicyDeclaresOneDecision(): void
    {
        self::assertSame(['requirementFor'], self::declaredMethods(AdditionalFactorPolicy::class));
    }

    /**
     * The passkey factor gate is asked before a registration starts, before one
     * is stored and before a removal, and about nothing else.
     *
     * @return void
     */
    public function testPasskeyFactorGateDeclaresItsThreeQuestions(): void
    {
        self::assertSame(['registering', 'removing', 'startingRegistration'], self::declaredMethods(PasskeyFactorGate::class));
    }

    /**
     * Every passkey factor gate question takes the client, and a registration's
     * also the pending credential last.
     *
     * @return void
     */
    public function testPasskeyFactorGateIsHandedTheClientAndThePendingCredential(): void
    {
        $names = static fn (array $parameters): array => array_map(static fn (\ReflectionParameter $parameter): string => $parameter->getName(), $parameters);

        $registering = (new \ReflectionMethod(PasskeyFactorGate::class, 'registering'))->getParameters();
        $removing    = (new \ReflectionMethod(PasskeyFactorGate::class, 'removing'))->getParameters();

        self::assertSame(['identity', 'application', 'passkey', 'binding', 'name', 'client', 'pending'], $names($registering));
        self::assertSame(['identity', 'application', 'passkeyId', 'credentialId', 'client'], $names($removing));
        self::assertSame(ClientContext::class, (string) $registering[5]->getType());
        self::assertSame('?' . Secret::class, (string) $registering[6]->getType());
        self::assertSame(ClientContext::class, (string) $removing[4]->getType());
        self::assertFalse($registering[5]->isOptional());
        self::assertFalse($registering[6]->isOptional());
        self::assertFalse($removing[4]->isOptional());

        $starting = (new \ReflectionMethod(PasskeyFactorGate::class, 'startingRegistration'))->getParameters();

        self::assertSame(['identity', 'application', 'binding', 'client', 'pending'], $names($starting));
        $types = array_map(static fn (\ReflectionParameter $parameter): string => (string) $parameter->getType(), array_slice($starting, 2));

        self::assertSame(['?' . ProofBinding::class, ClientContext::class, '?' . Secret::class], $types);
    }

    /**
     * The external identity link contract declares one lookup, by connection,
     * issuer, subject and NameID format, and nothing that finds a link by
     * anything else.
     *
     * @return void
     */
    public function testExternalIdentityLinksDeclaresOneLookup(): void
    {
        self::assertSame(['find'], self::declaredMethods(ExternalIdentityLinks::class));
        $parameters = (new \ReflectionMethod(ExternalIdentityLinks::class, 'find'))->getParameters();

        $names = array_map(static fn (\ReflectionParameter $parameter): string => $parameter->getName(), $parameters);

        self::assertSame(['connectionId', 'issuer', 'subject', 'nameIdFormat'], $names);
    }

    /**
     * `AuthenticationEvent` declares only the context every package event
     * carries.
     *
     * @return void
     */
    public function testAuthenticationEventDeclaresOnlyItsContext(): void
    {
        self::assertSame(['context'], self::declaredMethods(AuthenticationEvent::class));
    }

    /**
     * Every event the package ships implements `AuthenticationEvent`, so one
     * listener on the contract receives them all.
     *
     * @return void
     */
    public function testEveryPackageEventImplementsAuthenticationEvent(): void
    {
        foreach (self::eventClasses() as $class) {
            self::assertTrue((new \ReflectionClass($class))->implementsInterface(AuthenticationEvent::class), $class);
        }
    }

    /**
     * No package event defers to the last transaction of any connection, so one
     * that reports a write follows only its own row's connection.
     *
     * @return void
     */
    public function testNoPackageEventDispatchesAfterCommit(): void
    {
        foreach (self::eventClasses() as $class) {
            self::assertFalse((new \ReflectionClass($class))->implementsInterface(ShouldDispatchAfterCommit::class), $class);
        }
    }

    /**
     * "Tokens valid after" is a capability an identity or principal declares on
     * its own: reading the time and moving it forward.
     *
     * @return void
     */
    public function testTokensValidAfterIsACapabilityOfItsOwn(): void
    {
        self::assertSame(['getTokensValidAfter', 'invalidateTokensIssuedBefore'], self::declaredMethods(HasTokensValidAfter::class));
        self::assertNotContains(HasTokensValidAfter::class, (new \ReflectionClass(Identity::class))->getInterfaceNames());
        self::assertNotContains(HasTokensValidAfter::class, (new \ReflectionClass(Principal::class))->getInterfaceNames());
    }

    /**
     * `freshProof()`, `freshUntil()` and `metUntil()` each take, after the
     * requirement, whether the session is judged as committed.
     *
     * @return void
     */
    public function testTheFreshnessContractCarriesItsReadMode(): void
    {
        $expected = [
            'freshProof' => ['session', 'operation', 'requirement', 'current'],
            'freshUntil' => ['session', 'operation', 'requirement', 'current'],
            'metUntil'   => ['session', 'operation', 'requirement', 'current', 'excludingFactor'],
        ];

        foreach ($expected as $method => $names) {
            $parameters = (new \ReflectionMethod(FreshnessPolicy::class, $method))->getParameters();
            $current    = $parameters[3];

            self::assertSame($names, array_map(static fn (\ReflectionParameter $parameter): string => $parameter->getName(), $parameters), $method);
            self::assertSame('bool', (string) $current->getType(), $method);
            self::assertFalse($current->getDefaultValue(), $method);
        }
    }

    /**
     * No package contract names a method after a device: the record is a
     * session everywhere.
     *
     * @return void
     */
    public function testNoContractNamesAMethodAfterADevice(): void
    {
        $contracts = glob(dirname(__DIR__, 3) . '/src/Contracts/*.php') ?: [];

        self::assertNotEmpty($contracts);

        foreach ($contracts as $file) {
            $interface = 'SineMacula\Laravel\Authentication\Contracts\\' . basename($file, '.php');

            self::assertTrue(interface_exists($interface), $interface);

            foreach (self::declaredMethods($interface) as $method) {
                self::assertStringNotContainsStringIgnoringCase('device', $method, $interface . '::' . $method);
            }
        }
    }

    /**
     * Every class under `src/Events` but the context they carry.
     *
     * @return non-empty-list<class-string>
     */
    private static function eventClasses(): array
    {
        $events = [];

        foreach (glob(dirname(__DIR__, 3) . '/src/Events/*.php') ?: [] as $file) {

            $class = 'SineMacula\Laravel\Authentication\Events\\' . basename($file, '.php');

            if ($class === EventContext::class) {
                continue;
            }

            self::assertTrue(class_exists($class), $class);

            $events[] = $class;
        }

        self::assertNotEmpty($events);

        return $events;
    }

    /**
     * The sorted names of the methods an interface declares itself, without the
     * ones it inherits.
     *
     * @param  class-string  $interface
     * @return list<string>
     */
    private static function declaredMethods(string $interface): array
    {
        $reflection = new \ReflectionClass($interface);

        $names = array_map(
            static fn (\ReflectionMethod $method): string => $method->getName(),
            array_filter(
                $reflection->getMethods(),
                static fn (\ReflectionMethod $method): bool => $method->getDeclaringClass()->getName() === $interface,
            ),
        );

        sort($names);

        return $names;
    }
}
