<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Cryptography\Keys;

use MiladRahimi\Jwt\Exceptions\InvalidKeyException;

class MlDsaPrivateKey
{
    /**
     * @var resource|\OpenSSLAsymmetricKey The OpenSSL key handle.
     * @phpstan-var resource
     */
    protected $resource;

    protected ?string $id;

    /**
     * @param string $key Key file path or string content
     * @param string $passphrase Key passphrase
     * @param string|null $id Key identifier
     *
     * @throws InvalidKeyException
     */
    public function __construct(string $key, string $passphrase = '', ?string $id = null)
    {
        // PHP has no ML-DSA constant to check. This one appeared in PHP 8.4 together with the support for signing
        // without a digest, which ML-DSA needs too, so it gates the whole algorithm at key construction.
        if (!defined('OPENSSL_KEYTYPE_ED448')) {
            throw new InvalidKeyException('ML-DSA keys require PHP 8.4 or later with OpenSSL 3.5 or later.');
        }

        $content = is_file($key) ? (string)file_get_contents($key) : $key;

        // Drop errors left by earlier OpenSSL calls: the first one reported below must be about this key.
        while (openssl_error_string() !== false) {
            continue;
        }

        $resource = openssl_pkey_get_private($content, $passphrase);
        if ($resource === false) {
            $error = openssl_error_string() ?: 'The key is not valid.';

            // OpenSSL below 3.5 reports an ML-DSA key as unsupported, exactly like content that is not a key at all.
            if (strpos($error, 'DECODER routines::unsupported') !== false) {
                $error = 'The key is not valid, or OpenSSL is older than 3.5. ' . $error;
            }

            throw new InvalidKeyException($error);
        }

        $this->resource = $resource;

        $this->id = $id;
    }

    /**
     * @return resource|\OpenSSLAsymmetricKey The OpenSSL key handle.
     * @phpstan-return resource
     */
    public function getResource()
    {
        return $this->resource;
    }

    public function getId(): ?string
    {
        return $this->id;
    }
}
