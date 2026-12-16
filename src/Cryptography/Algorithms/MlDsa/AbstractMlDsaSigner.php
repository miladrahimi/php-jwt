<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa;

use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPrivateKey;
use MiladRahimi\Jwt\Cryptography\Signer;
use MiladRahimi\Jwt\Exceptions\SigningException;

use function strlen;

/**
 * Signs tokens with ML-DSA (FIPS 204, RFC 9964), a post-quantum signature scheme, via OpenSSL. Requires PHP 8.4
 * and OpenSSL 3.5 or later; `MlDsaPrivateKey` enforces that at construction.
 */
abstract class AbstractMlDsaSigner implements Signer
{
    use Algorithm;

    protected MlDsaPrivateKey $privateKey;

    public function __construct(MlDsaPrivateKey $privateKey)
    {
        $this->privateKey = $privateKey;
    }

    /**
     * {@inheritDoc}
     */
    public function sign(string $message): string
    {
        // ML-DSA hashes internally, so no digest algorithm (`0`) is passed to OpenSSL.
        if (openssl_sign($message, $signature, $this->privateKey->getResource(), 0) !== true) {
            throw new SigningException(openssl_error_string() ?: 'OpenSSL cannot sign the token.');
        }

        // OpenSSL signs with whatever algorithm the key belongs to, so a key of another parameter set (or of
        // another family) would silently produce a token that contradicts its `alg` header.
        if (!is_string($signature) || strlen($signature) !== $this->signatureSize()) {
            throw new SigningException("The private key is not an `{$this->name()}` key.");
        }

        return $signature;
    }

    /**
     * {@inheritDoc}
     */
    public function kid(): ?string
    {
        return $this->privateKey->getId();
    }

    public function getPrivateKey(): MlDsaPrivateKey
    {
        return $this->privateKey;
    }
}
