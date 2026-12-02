<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Contracts;

use Carbon\CarbonImmutable;
use SineMacula\Laravel\Authentication\Http\ClientContext;
use SineMacula\Laravel\Authentication\Passkeys\PasskeyFactorAssociation;
use SineMacula\Laravel\Authentication\Passkeys\RegisteredPasskey;
use SineMacula\Laravel\Authentication\Proofs\ProofBinding;
use SineMacula\Laravel\Authentication\Secrets\Secret;

/**
 * Lets a factor package refuse a passkey registration before it starts, and
 * refuse or join one, or a removal, inside the transaction that makes it.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface PasskeyFactorGate
{
    /** @var int Fewest seconds of authority a registration ceremony is started with. */
    public const int MIN_REGISTRATION_SECONDS = 30;

    /**
     * Before a registration's options are issued, outside any transaction and
     * with the pending credential as presented, unproven: throw to refuse, or
     * answer when the authority to register ends (`null` for never). Refuse
     * when it ends within `MIN_REGISTRATION_SECONDS`.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @param  string  $application
     * @param  ?\SineMacula\Laravel\Authentication\Proofs\ProofBinding  $binding
     * @param  \SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @param  ?\SineMacula\Laravel\Authentication\Secrets\Secret  $pending
     * @return ?\Carbon\CarbonImmutable
     */
    public function startingRegistration(
        Identity $identity,
        string $application,
        ?ProofBinding $binding,
        ClientContext $client,
        #[\SensitiveParameter] ?Secret $pending,
    ): ?CarbonImmutable;

    /**
     * Before the passkey is stored: associate it as a factor, answer `null` to
     * leave it a sign-in credential, or throw to refuse it.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @param  string  $application
     * @param  \SineMacula\Laravel\Authentication\Passkeys\RegisteredPasskey  $passkey
     * @param  ?\SineMacula\Laravel\Authentication\Proofs\ProofBinding  $binding
     * @param  ?string  $name
     * @param  \SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @param  ?\SineMacula\Laravel\Authentication\Secrets\Secret  $pending
     * @return ?\SineMacula\Laravel\Authentication\Passkeys\PasskeyFactorAssociation
     */
    public function registering(
        Identity $identity,
        string $application,
        RegisteredPasskey $passkey,
        ?ProofBinding $binding,
        ?string $name,
        ClientContext $client,
        #[\SensitiveParameter] ?Secret $pending,
    ): ?PasskeyFactorAssociation;

    /**
     * Before the identity's passkey is removed: throw to refuse the removal, or
     * answer the factor package's completion of it.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Identity  $identity
     * @param  string  $application
     * @param  string  $passkeyId
     * @param  string  $credentialId
     * @param  \SineMacula\Laravel\Authentication\Http\ClientContext  $client
     * @return ?object
     */
    public function removing(Identity $identity, string $application, string $passkeyId, #[\SensitiveParameter] string $credentialId, ClientContext $client): ?object;
}
