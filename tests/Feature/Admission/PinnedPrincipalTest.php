<?php

declare(strict_types = 1);

namespace Tests\Feature\Admission;

use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\Relation;
use Mockery\Adapter\Phpunit\MockeryPHPUnitIntegration;
use Mockery\MockInterface;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authentication\Admission\PinnedPrincipal;
use SineMacula\Laravel\Authentication\Contracts\HasSessions;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Contracts\Principal;
use SineMacula\Laravel\Authentication\Contracts\PrincipalResolver;
use Tests\Unit\Stubs\Stub3dPrincipal;

/**
 * Feature tests for proving that a principal someone else named belongs to an
 * identity.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PinnedPrincipal::class)]
final class PinnedPrincipalTest extends TestCase
{
    use MockeryPHPUnitIntegration;

    /** @var \Mockery\MockInterface&\SineMacula\Laravel\Authentication\Contracts\PrincipalResolver The resolver the pin goes through. */
    private MockInterface $resolver;

    /** @var \Mockery\MockInterface&\SineMacula\Laravel\Authentication\Contracts\Identity The identity the pin must belong to. */
    private MockInterface $identity;

    /**
     * Build the resolver and an identity with identifier 7.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->resolver = \Mockery::mock(PrincipalResolver::class);
        $this->identity = \Mockery::mock(Identity::class);
        $this->identity->shouldReceive('getAuthIdentifier')->andReturn(7);
    }

    /**
     * A pin the identity owns resolves through the hinted path to the
     * resolver's own instance.
     *
     * @return void
     */
    public function testAnOwnedPinResolvesToTheResolversInstance(): void
    {
        $pinned   = $this->principal('p-1');
        $resolved = $this->principal('p-1', $this->identity);

        $this->resolver->shouldReceive('resolve')->once()->with($this->identity, 'p-1')->andReturn($resolved);

        self::assertSame($resolved, PinnedPrincipal::resolve($this->resolver, $this->identity, $pinned));
    }

    /**
     * Anything but the pinned principal itself does not prove the pin.
     *
     * @return void
     */
    public function testAPinTheResolverDoesNotReturnExactlyIsRefused(): void
    {
        $pinned = $this->principal('p-1');
        $other  = \Mockery::mock(Principal::class, HasSessions::class);
        $other->shouldReceive('getPrincipalIdentifier')->andReturn('p-1');

        $this->resolver->shouldReceive('resolve')->with($this->identity, 'p-1')->andReturn(null, $this->principal('p-2', $this->identity), $other);

        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, $pinned));
        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, $pinned));
        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, $pinned));
    }

    /**
     * An identifier resolves to the identity's principal of that identifier,
     * and to nothing for any other.
     *
     * @return void
     */
    public function testAnIdentifierResolvesToTheIdentitysOwnPrincipal(): void
    {
        $resolved = $this->principal('7', $this->identity);
        $victim   = \Mockery::mock(Identity::class);
        $victim->shouldReceive('getAuthIdentifier')->andReturn(8);

        $this->resolver->shouldReceive('resolve')->with($this->identity, 7)->andReturn($resolved);
        $this->resolver->shouldReceive('resolve')->with($this->identity, 'p-1')->andReturn(null, $resolved, $this->principal('p-1', $victim));

        self::assertSame($resolved, PinnedPrincipal::resolve($this->resolver, $this->identity, 7));
        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, 'p-1'));
        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, 'p-1'));
        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, 'p-1'));
    }

    /**
     * An unsaved pin can never match.
     *
     * @return void
     */
    public function testAPinWithoutAnIdentifierIsRefused(): void
    {
        $pinned = $this->principal(null, $this->identity);

        $this->resolver->shouldReceive('resolve')->once()->with($this->identity)->andReturn($pinned);

        self::assertNull(PinnedPrincipal::resolve($this->resolver, $this->identity, $pinned));
    }

    /**
     * A principal is owned only by the same class of identity with the same
     * identifier.
     *
     * @return void
     */
    public function testOwnershipNeedsTheSameClassAndIdentifier(): void
    {
        $victim = \Mockery::mock(Identity::class);
        $victim->shouldReceive('getAuthIdentifier')->andReturn(8);

        $otherClass = \Mockery::mock(Identity::class, HasSessions::class);
        $otherClass->shouldReceive('getAuthIdentifier')->andReturn(7);

        $unreadable = $this->principal('p-1');
        $unreadable->shouldReceive('getIdentity')->andThrow(new \LogicException('The owner cannot be loaded.'));

        self::assertTrue(PinnedPrincipal::isOwnedBy($this->principal('p-1', $this->identity), $this->identity));
        self::assertFalse(PinnedPrincipal::isOwnedBy($this->principal('p-1', $victim), $this->identity));
        self::assertFalse(PinnedPrincipal::isOwnedBy($this->principal('p-1', $otherClass), $this->identity));
        self::assertFalse(PinnedPrincipal::isOwnedBy($unreadable, $this->identity));
    }

    /**
     * An Eloquent principal's owner is read from its own stored key, never from
     * a relation already set on it.
     *
     * @return void
     */
    public function testAnEloquentPrincipalsOwnerIsReadFromItsStoredKey(): void
    {
        $owner = \Mockery::mock(BelongsTo::class);
        $owner->shouldReceive('getResults')->once()->andReturn($this->identity);

        $owned = new class extends Stub3dPrincipal {};

        $owned::resolveRelationUsing('identity', static fn (): Relation => $owner);

        $owned->forceFill(['id' => 5]);
        $owned->exists              = true;
        $owned->preventsLazyLoading = true;

        self::assertTrue(PinnedPrincipal::isOwnedBy($owned, $this->identity));

        $vouched = new Stub3dPrincipal;
        $vouched->forceFill(['id' => 5]);
        $vouched->setRelation('identity', $this->identity);

        self::assertFalse(PinnedPrincipal::isOwnedBy($vouched, $this->identity));
    }

    /**
     * `PinnedPrincipal` is a static utility that cannot be instantiated.
     *
     * @return void
     *
     * @SuppressWarnings("php:S3011")
     */
    public function testConstructorIsPrivate(): void
    {
        $reflection  = new \ReflectionClass(PinnedPrincipal::class);
        $constructor = $reflection->getConstructor();

        self::assertNotNull($constructor);
        self::assertTrue($constructor->isPrivate());

        $instance = $reflection->newInstanceWithoutConstructor();
        $constructor->invoke($instance);
    }

    /**
     * Build a principal with the identifier, owned by the identity when one is
     * given.
     *
     * @param  ?string  $identifier
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Identity  $owner
     * @return \Mockery\MockInterface&\SineMacula\Laravel\Authentication\Contracts\Principal
     */
    private function principal(?string $identifier, ?Identity $owner = null): MockInterface
    {
        $principal = \Mockery::mock(Principal::class);
        $principal->shouldReceive('getPrincipalIdentifier')->andReturn($identifier);

        if ($owner !== null) {
            $principal->shouldReceive('getIdentity')->andReturn($owner);
        }

        return $principal;
    }
}
