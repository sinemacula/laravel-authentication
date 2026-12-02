<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\ApiKeys;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Str;
use SineMacula\Laravel\Authentication\Admission\PinnedPrincipal;
use SineMacula\Laravel\Authentication\Admission\PrincipalAdmission;
use SineMacula\Laravel\Authentication\Contracts\AuthenticationEvent;
use SineMacula\Laravel\Authentication\Contracts\Identity;
use SineMacula\Laravel\Authentication\Contracts\MachineIdentity;
use SineMacula\Laravel\Authentication\Contracts\Principal;
use SineMacula\Laravel\Authentication\Contracts\ScopeRegistry;
use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Database\AfterCommit;
use SineMacula\Laravel\Authentication\Database\GrammarExpression;
use SineMacula\Laravel\Authentication\Database\WriteConnection;
use SineMacula\Laravel\Authentication\Events\ApiKeyIssued;
use SineMacula\Laravel\Authentication\Events\ApiKeyRevoked;
use SineMacula\Laravel\Authentication\Events\ApiKeyRotated;
use SineMacula\Laravel\Authentication\Events\Enums\FailureReason;
use SineMacula\Laravel\Authentication\Events\EventContext;
use SineMacula\Laravel\Authentication\Exceptions\TenantUnavailableException;
use SineMacula\Laravel\Authentication\Models\ApiKey;
use SineMacula\Laravel\Authentication\Runtime\GuardContext;
use SineMacula\Laravel\Authentication\Scopes\Scopes;
use SineMacula\Laravel\Authentication\Support\IdentifierCoercion;
use SineMacula\Laravel\Authentication\Support\PrincipalReference;

/**
 * A guard's API keys, `Auth::apiKeys($guard)`: issue, rotate, revoke and list a
 * principal's keys.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class ApiKeyService
{
    /** @var int Public parts drawn before giving up on a unique one. */
    private const int ISSUE_ATTEMPTS = 3;

    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Authentication\Runtime\GuardContext  $context
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  ?\Closure(string): string  $publicParts
     */
    public function __construct(

        /** The context of the guard whose keys these are. */
        private GuardContext $context,

        /** Container the scope registry and the transactions manager are resolved from. */
        private Container $container,

        /** Draws a new public part under a prefix; the package's secure generator unless given. */
        private ?\Closure $publicParts = null,
    ) {}

    /**
     * Issue a key to the non-human identity, acting as the principal, granting
     * the scopes.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\MachineIdentity  $identity
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  array<array-key, mixed>  $scopes
     * @param  ?string  $name
     * @param  ?\Carbon\CarbonInterface  $expiresAt
     * @return \SineMacula\Laravel\Authentication\ApiKeys\IssuedApiKey
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     * @throws \UnexpectedValueException
     * @throws \SineMacula\Laravel\Authentication\Exceptions\InvalidScopeException
     * @throws \SineMacula\Laravel\Authentication\Exceptions\TenantUnavailableException
     */
    public function issue(MachineIdentity $identity, Principal $principal, array $scopes = [], ?string $name = null, ?CarbonInterface $expiresAt = null): IssuedApiKey
    {
        $now       = CarbonImmutable::now()->startOfSecond();
        $principal = $this->actingPrincipal($identity, $principal);
        $granted   = Scopes::grantable($this->scopeRegistry(), $this->context->name(), $principal, $scopes);
        $tenant    = WriteConnection::during($principal, static fn (): ?Tenant => $principal->getTenant());

        [$key, $issued] = $this->insert([
            'guard'                => $this->context->name(),
            'name'                 => ApiKeyRules::name($name),
            'authenticatable_type' => CredentialBinding::ownerType($identity),
            'authenticatable_id'   => IdentifierCoercion::stringify($identity->getAuthIdentifier()),
            'principal_type'       => PrincipalReference::type($principal),
            'principal_id'         => PrincipalReference::id($principal),
            'tenant_type'          => CredentialBinding::tenantType($tenant),
            'tenant_id'            => IdentifierCoercion::stringify($tenant?->getTenantIdentifier()),
            'scopes'               => $granted,
            'expires_at'           => ApiKeyRules::expiry($expiresAt, $now),
        ], $now);

        $this->report($key, new ApiKeyIssued($this->eventContext($key, $identity, $principal, $tenant)));

        return $issued;
    }

    /**
     * Rotate the principal's live key, ending it once the overlap passes, or
     * `null` when it has no such key or is no longer in the key's tenant.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  string  $keyId
     * @param  ?int  $overlapSeconds
     * @param  ?\Carbon\CarbonInterface  $expiresAt
     * @return ?\SineMacula\Laravel\Authentication\ApiKeys\IssuedApiKey
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     * @throws \SineMacula\Laravel\Authentication\Exceptions\InvalidScopeException
     * @throws \Throwable
     */
    public function rotate(Principal $principal, string $keyId, ?int $overlapSeconds = null, ?CarbonInterface $expiresAt = null): ?IssuedApiKey
    {
        $now       = CarbonImmutable::now()->startOfSecond();
        $deadline  = $now->addSeconds(ApiKeyRules::overlap($overlapSeconds));
        $expiry    = ApiKeyRules::expiry($expiresAt, $now);
        $rotatable = $this->rotatable($principal, $keyId, $now);

        if ($rotatable === null) {
            return null;
        }

        [$previous, $tenant] = $rotatable;

        $granted = Scopes::grantable($this->scopeRegistry(), $this->context->name(), $principal, $previous->scopes);
        $rotated = $previous->getConnection()->transaction(fn (): ?array => $this->replace($previous, $deadline, $now, [
            'guard'                => $previous->guard,
            'name'                 => $previous->name,
            'authenticatable_type' => $previous->authenticatable_type,
            'authenticatable_id'   => $previous->authenticatable_id,
            'principal_type'       => $previous->principal_type,
            'principal_id'         => $previous->principal_id,
            'tenant_type'          => $previous->tenant_type,
            'tenant_id'            => $previous->tenant_id,
            'scopes'               => $granted,
            'expires_at'           => $expiry,
        ]));

        if ($rotated === null) {
            return null;
        }

        [$key, $issued] = $rotated;

        $this->report($key, new ApiKeyRotated($this->eventContext($key, $this->owner($key), $principal, $tenant), $previous->id));

        return $issued;
    }

    /**
     * Revoke the principal's key, and whether this call revoked it.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  string  $keyId
     * @return bool
     *
     * @throws \LogicException
     *
     * @imperative
     */
    public function revoke(Principal $principal, string $keyId): bool
    {
        $now = CarbonImmutable::now()->startOfSecond();
        $key = $this->owned($principal, $keyId);

        if ($key === null) {
            return false;
        }

        $at      = $key->fromDateTime($now);
        $revoked = $this->ofPrincipal($key->principal_type, $key->principal_id)
            ->where('id', $key->id)
            ->toBase()
            ->whereNull('revoked_at')
            ->update(['revoked_at' => $at, 'updated_at' => $at]);

        if ($revoked === 0) {
            return false;
        }

        $tenant = self::tenantOf($principal);

        $this->report($key, new ApiKeyRevoked($this->eventContext($key, $this->owner($key), $principal, CredentialBinding::recordsTenant($key, $tenant) ? $tenant : null)));

        return true;
    }

    /**
     * What may be shown about the principal's key on the guard, or `null` when
     * it has no such key.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  string  $keyId
     * @return ?\SineMacula\Laravel\Authentication\ApiKeys\ApiKeySummary
     */
    public function find(Principal $principal, string $keyId): ?ApiKeySummary
    {
        $key = $this->owned($principal, $keyId);

        return $key === null ? null : ApiKeySummary::of($key);
    }

    /**
     * What may be shown about each of the principal's keys on the guard,
     * revoked, expired and rotated ones included, newest first.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @return list<\SineMacula\Laravel\Authentication\ApiKeys\ApiKeySummary>
     */
    public function keys(Principal $principal): array
    {
        $id = PrincipalReference::id($principal);

        if ($id === null) {
            return [];
        }

        $type  = PrincipalReference::type($principal);
        $guard = $this->context->name();

        /** @var list<\SineMacula\Laravel\Authentication\ApiKeys\ApiKeySummary> */
        return $this->ofPrincipal($type, $id)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->get()
            ->filter(static fn (ApiKey $key): bool => self::isOf($key, $guard, $type, $id))
            ->map(ApiKeySummary::of(...))
            ->values()
            ->all();
    }

    /**
     * The principal's key that can be rotated, with the tenant it rotates in,
     * or `null` when there is none.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  string  $keyId
     * @param  \Carbon\CarbonImmutable  $now
     * @return ?array{0: \SineMacula\Laravel\Authentication\Models\ApiKey, 1: ?\SineMacula\Laravel\Authentication\Contracts\Tenant}
     */
    private function rotatable(Principal $principal, string $keyId, CarbonImmutable $now): ?array
    {
        $previous = $this->owned($principal, $keyId);

        if ($previous === null || ApiKeyLookup::refusal($previous, $this->context->name(), $now) !== null || $previous->rotated_at !== null) {
            return null;
        }

        try {
            $tenant = WriteConnection::during($principal, static fn (): ?Tenant => $principal->getTenant());
        } catch (TenantUnavailableException) {
            return null;
        }

        // A replacement in a tenant the principal left could not authenticate.
        return CredentialBinding::recordsTenant($previous, $tenant) ? [$previous, $tenant] : null;
    }

    /**
     * End the previous key at the deadline and insert its replacement, or
     * `null` when another write got there first.
     *
     * @param  \SineMacula\Laravel\Authentication\Models\ApiKey  $previous
     * @param  \Carbon\CarbonImmutable  $deadline
     * @param  \Carbon\CarbonImmutable  $now
     * @param  array<string, mixed>  $row
     * @return ?array{0: \SineMacula\Laravel\Authentication\Models\ApiKey, 1: \SineMacula\Laravel\Authentication\ApiKeys\IssuedApiKey}
     *
     * @throws \InvalidArgumentException
     * @throws \UnexpectedValueException
     */
    private function replace(ApiKey $previous, CarbonImmutable $deadline, CarbonImmutable $now, array $row): ?array
    {
        $id   = Str::uuid7()->toString();
        $ends = (string) $previous->fromDateTime($deadline);
        $at   = $previous->fromDateTime($now);

        $replaced = $previous->newQuery()
            ->toBase()
            ->where('id', $previous->id)
            ->where('guard', $previous->guard)
            ->where('principal_type', $previous->principal_type)
            ->where('principal_id', $previous->principal_id)
            ->whereNull('revoked_at')
            ->whereNull('rotated_at')
            ->where(static fn (QueryBuilder $query): QueryBuilder => $query->whereNull('expires_at')->orWhere('expires_at', '>', $at))
            ->update([
                'expires_at'  => new GrammarExpression('CASE WHEN %1$s IS NULL OR %1$s > %2$s THEN %2$s ELSE %1$s END', ['expires_at'], [$ends]),
                'rotated_at'  => $at,
                'replaced_by' => $id,
                'updated_at'  => $at,
            ]);

        return $replaced === 0 ? null : $this->insert($row, $now, $id);
    }

    /**
     * Insert a key with a new secret, redrawing its public part while it
     * collides with a stored key's.
     *
     * @param  array<string, mixed>  $row
     * @param  \Carbon\CarbonImmutable  $now
     * @param  ?string  $id
     * @return array{0: \SineMacula\Laravel\Authentication\Models\ApiKey, 1: \SineMacula\Laravel\Authentication\ApiKeys\IssuedApiKey}
     *
     * @throws \InvalidArgumentException
     * @throws \UnexpectedValueException
     */
    private function insert(array $row, CarbonImmutable $now, ?string $id = null): array
    {
        $prefix = ApiKeySettings::prefix();
        $secret = ApiKeyToken::newSecret();
        $key    = new ApiKey;

        $key->forceFill($row + [
            'id'           => $id ?? Str::uuid7()->toString(),
            'secret_hash'  => ApiKeyToken::digest($secret),
            'last_used_at' => null,
            'rotated_at'   => null,
            'replaced_by'  => null,
            'revoked_at'   => null,
            'created_at'   => $now,
            'updated_at'   => $now,
        ]);

        for ($attempt = 1; $attempt <= self::ISSUE_ATTEMPTS; $attempt++) {

            $key->forceFill(['public_id' => ($this->publicParts ?? ApiKeyToken::newPublicPart(...))($prefix)]);

            if ($key->newQuery()->toBase()->insertOrIgnore($key->getAttributes()) === 1) {

                $stored = $key->newFromBuilder($key->getAttributes());

                return [$stored, new IssuedApiKey($stored->id, ApiKeyToken::join($stored->public_id, $secret), ApiKeySummary::of($stored))];
            }
        }

        throw new \UnexpectedValueException(sprintf('Could not draw an API key public part that no stored key has in %d attempts.', self::ISSUE_ATTEMPTS));
    }

    /**
     * The principal as the guard's resolver returns it, once
     * `ApplicationAccess` lets it use the application.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\MachineIdentity  $identity
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @return \SineMacula\Laravel\Authentication\Contracts\Principal
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Authentication\Resolvers\UnresolvableIdentityException
     */
    private function actingPrincipal(MachineIdentity $identity, Principal $principal): Principal
    {
        $name     = $this->context->name();
        $resolved = PinnedPrincipal::resolve($this->context->resolver(), $identity, $principal);
        $refusal  = $resolved === null || PrincipalAdmission::mayUse($name, $resolved) ? null : FailureReason::PRINCIPAL_INELIGIBLE;

        return ApiKeyRules::principal($name, $resolved, $refusal);
    }

    /**
     * The guard's keys of the principal, read on the write connection.
     *
     * @param  string  $type
     * @param  string  $id
     * @return \Illuminate\Database\Eloquent\Builder<\SineMacula\Laravel\Authentication\Models\ApiKey>
     */
    private function ofPrincipal(string $type, string $id): Builder
    {
        return WriteConnection::query((new ApiKey)->newQuery())
            ->where('guard', $this->context->name())
            ->where('principal_type', $type)
            ->where('principal_id', $id);
    }

    /**
     * The principal's key with the id on the guard, or `null` when it has no
     * such key.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  string  $keyId
     * @return ?\SineMacula\Laravel\Authentication\Models\ApiKey
     */
    private function owned(Principal $principal, string $keyId): ?ApiKey
    {
        $id = PrincipalReference::id($principal);

        if ($id === null || !Str::isUuid($keyId)) {
            return null;
        }

        $type = PrincipalReference::type($principal);
        $key  = $this->ofPrincipal($type, $id)->where('id', $keyId)->first();

        return $key instanceof ApiKey && self::isOf($key, $this->context->name(), $type, $id) ? $key : null;
    }

    /**
     * Whether the key records exactly the guard and principal, which a
     * case-insensitive collation would not guarantee.
     *
     * @param  \SineMacula\Laravel\Authentication\Models\ApiKey  $key
     * @param  string  $guard
     * @param  string  $type
     * @param  string  $id
     * @return bool
     */
    private static function isOf(ApiKey $key, string $guard, string $type, string $id): bool
    {
        return $key->guard === $guard && $key->principal_type === $type && IdentifierCoercion::matches($key->principal_id, $id);
    }

    /**
     * The key's owner, reloaded through the guard's provider, when it is still
     * the identity the key records.
     *
     * @param  \SineMacula\Laravel\Authentication\Models\ApiKey  $key
     * @return ?\SineMacula\Laravel\Authentication\Contracts\Identity
     */
    private function owner(ApiKey $key): ?Identity
    {
        $identity = $this->context->provider()->retrieveById($key->authenticatable_id);

        return $identity instanceof Identity && CredentialBinding::isOwnedBy($key, $identity) ? $identity : null;
    }

    /**
     * The context of an event about the key.
     *
     * @param  \SineMacula\Laravel\Authentication\Models\ApiKey  $key
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Tenant  $tenant
     * @return \SineMacula\Laravel\Authentication\Events\EventContext
     */
    private function eventContext(ApiKey $key, ?Identity $identity, Principal $principal, ?Tenant $tenant): EventContext
    {
        $client = $this->context->client();

        return new EventContext($key->guard, $client, $identity, $principal, $tenant, credentialId: $key->id, scopes: $key->scopes);
    }

    /**
     * Dispatch the event once the key's writes are committed.
     *
     * @param  \SineMacula\Laravel\Authentication\Models\ApiKey  $key
     * @param  \SineMacula\Laravel\Authentication\Contracts\AuthenticationEvent  $event
     * @return void
     */
    private function report(ApiKey $key, AuthenticationEvent $event): void
    {
        $container = $this->container;

        (new AfterCommit(static fn (): mixed => $container->bound('db.transactions') ? $container->make('db.transactions') : null))
            ->run($key, fn () => $this->context->dispatch($event));
    }

    /**
     * The bound scope registry.
     *
     * @return \SineMacula\Laravel\Authentication\Contracts\ScopeRegistry
     */
    private function scopeRegistry(): ScopeRegistry
    {
        /** @var \SineMacula\Laravel\Authentication\Contracts\ScopeRegistry */
        return $this->container->make(ScopeRegistry::class);
    }

    /**
     * The principal's tenant, or `null` when it names none or cannot be loaded.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Principal  $principal
     * @return ?\SineMacula\Laravel\Authentication\Contracts\Tenant
     *
     * @throws \LogicException
     */
    private static function tenantOf(Principal $principal): ?Tenant
    {
        try {
            return WriteConnection::during($principal, static fn (): ?Tenant => $principal->getTenant());
        } catch (TenantUnavailableException) {
            return null;
        }
    }
}
