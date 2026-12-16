<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa;

/**
 * Resolves algorithm-specific values (name, signature size) from the RFC 9964 name.
 */
trait Algorithm
{
    protected static string $name;

    /**
     * {@inheritDoc}
     */
    public function name(): string
    {
        return static::$name;
    }

    /**
     * Returns the byte length of a signature, which is fixed and distinct for each parameter set (RFC 9964 §5).
     */
    protected function signatureSize(): int
    {
        return [
            'ML-DSA-44' => 2420,
            'ML-DSA-65' => 3309,
            'ML-DSA-87' => 4627,
        ][static::$name];
    }
}
