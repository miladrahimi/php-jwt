<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Tests\Cryptography\Keys;

use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPrivateKey;
use MiladRahimi\Jwt\Exceptions\InvalidKeyException;
use MiladRahimi\Jwt\Tests\TestCase;
use Throwable;

class MlDsaPrivateKeyTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function test_with_valid_key_file_it_should_pass()
    {
        $this->requireMlDsaSupport();

        $key = new MlDsaPrivateKey(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem');
        $this->assertNotNull($key->getResource());
    }

    /**
     * @throws Throwable
     */
    public function test_with_valid_key_string_it_should_pass()
    {
        $this->requireMlDsaSupport();

        $key = new MlDsaPrivateKey(file_get_contents(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem'));
        $this->assertNotNull($key->getResource());
    }

    /**
     * @throws Throwable
     */
    public function test_id()
    {
        $this->requireMlDsaSupport();

        $key = new MlDsaPrivateKey(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem', '', 'id-1');
        $this->assertEquals('id-1', $key->getId());
    }

    /**
     * @throws Throwable
     */
    public function test_with_passphrase_it_should_require_the_right_one()
    {
        $this->requireMlDsaSupport();

        $resource = openssl_pkey_get_private(
            file_get_contents(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem')
        );
        openssl_pkey_export($resource, $encrypted, 'secret');

        $this->assertNotNull((new MlDsaPrivateKey($encrypted, 'secret'))->getResource());

        $this->expectException(InvalidKeyException::class);
        new MlDsaPrivateKey($encrypted, 'wrong');
    }

    /**
     * @throws Throwable
     */
    public function test_with_invalid_key_path_it_should_fail()
    {
        $this->requireMlDsaSupport();

        $this->expectException(InvalidKeyException::class);
        new MlDsaPrivateKey('Invalid Key!');
    }

    /**
     * @throws Throwable
     */
    public function test_with_invalid_key_file_it_should_fail()
    {
        $this->requireMlDsaSupport();

        $this->expectException(InvalidKeyException::class);
        new MlDsaPrivateKey(__DIR__ . '/../../../assets/file.empty');
    }

    /**
     * The exception names the OpenSSL floor and carries the underlying error explaining why the key was rejected.
     *
     * @throws Throwable
     */
    public function test_with_invalid_key_it_should_carry_the_openssl_error()
    {
        $this->requireMlDsaSupport();

        while (openssl_error_string() !== false) {
            continue;
        }

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessageMatches('/^The key is not valid, or OpenSSL is older than 3\.5\. error:/');
        new MlDsaPrivateKey('Invalid Key!');
    }

    /**
     * On PHP below 8.4, construction fails fast with a clear message.
     *
     * @throws Throwable
     */
    public function test_without_php_support_it_should_fail()
    {
        if (defined('OPENSSL_KEYTYPE_ED448')) {
            $this->markTestSkipped('This PHP version supports ML-DSA keys.');
        }

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('ML-DSA keys require PHP 8.4 or later with OpenSSL 3.5 or later.');
        new MlDsaPrivateKey(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem');
    }

    /**
     * On PHP 8.4+ built against an older OpenSSL, the key cannot be loaded and the message says why.
     *
     * @throws Throwable
     */
    public function test_without_openssl_support_it_should_fail()
    {
        if (!defined('OPENSSL_KEYTYPE_ED448') || $this->supportsMlDsa()) {
            $this->markTestSkipped('This environment is not PHP 8.4 or later with OpenSSL below 3.5.');
        }

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('OpenSSL is older than 3.5.');
        new MlDsaPrivateKey(__DIR__ . '/../../../assets/keys/ml-dsa-44-private.pem');
    }
}
