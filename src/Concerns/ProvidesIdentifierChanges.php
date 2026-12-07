<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Concerns;

use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authentication\Identifiers\IdentifierType;

/**
 * Provides a default `HasChangeableIdentifiers` implementation on an Eloquent
 * identity, on the columns `ProvidesIdentifierVerification` reads.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @phpstan-require-implements \SineMacula\Laravel\Authentication\Contracts\HasChangeableIdentifiers
 */
trait ProvidesIdentifierChanges
{
    use ProvidesIdentifierVerification;

    /**
     * Replace the identifier with one already proven and record it as verified,
     * through the model, when the locked row still holds `$current` byte for
     * byte.
     *
     * @param  string  $type
     * @param  ?string  $current
     * @param  string  $replacement
     * @return bool
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     * @throws \Throwable
     *
     * @imperative
     */
    public function replaceIdentifier(string $type, ?string $current, string $replacement): bool
    {
        $column = $this->getVerifiedAtName(IdentifierType::assertValid($type));

        return $this->getConnection()->transaction(function () use ($type, $current, $replacement, $column): bool {

            $row = $this->lockedIdentityRow();

            if ($row === null || !self::isIdentifier($row->getRawOriginal($type), $current)) {
                return false;
            }

            $this->saveIdentityRow($row, [$type => $replacement, $column => $this->fromDateTime(Carbon::now())]);

            return true;
        });
    }

    /**
     * Whether the stored identifier is the one given, byte for byte, `null`
     * matching a `null` or empty column.
     *
     * @param  mixed  $stored
     * @param  ?string  $identifier
     * @return bool
     */
    private static function isIdentifier(mixed $stored, ?string $identifier): bool
    {
        return $identifier === null ? $stored === null || $stored === '' : $stored === $identifier;
    }
}
