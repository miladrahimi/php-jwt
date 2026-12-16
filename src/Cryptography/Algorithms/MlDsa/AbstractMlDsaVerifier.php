<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa;

use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPublicKey;
use MiladRahimi\Jwt\Cryptography\NamedVerifier;
use MiladRahimi\Jwt\Exceptions\InvalidSignatureException;

use function strlen;

/**
 * Verifies tokens signed with ML-DSA (FIPS 204, RFC 9964), a post-quantum signature scheme, via OpenSSL. Requires
 * PHP 8.4 and OpenSSL 3.5 or later; `MlDsaPublicKey` enforces that at construction.
 */
abstract class AbstractMlDsaVerifier implements NamedVerifier
{
    use Algorithm;

    protected MlDsaPublicKey $publicKey;

    public function __construct(MlDsaPublicKey $publicKey)
    {
        $this->publicKey = $publicKey;
    }

    /**
     * {@inheritDoc}
     */
    public function verify(string $plain, string $signature): void
    {
        // The length identifies the parameter set, so this also rejects keys and signatures of another one.
        if (strlen($signature) !== $this->signatureSize()) {
            throw new InvalidSignatureException('The signature length is not valid.');
        }

        // ML-DSA hashes internally, so no digest algorithm (`0`) is passed to OpenSSL.
        if (openssl_verify($plain, $signature, $this->publicKey->getResource(), 0) !== 1) {
            throw new InvalidSignatureException(openssl_error_string() ?: 'The signature is not valid.');
        }
    }

    /**
     * {@inheritDoc}
     */
    public function kid(): ?string
    {
        return $this->publicKey->getId();
    }

    public function getPublicKey(): MlDsaPublicKey
    {
        return $this->publicKey;
    }
}
