<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Tests\Cryptography\Keys;

use MiladRahimi\Jwt\Cryptography\Keys\Ed448PrivateKey;
use MiladRahimi\Jwt\Exceptions\InvalidKeyException;
use MiladRahimi\Jwt\Tests\TestCase;
use Throwable;

class Ed448PrivateKeyTest extends TestCase
{
    private function requireEd448Support(): void
    {
        if (!defined('OPENSSL_KEYTYPE_ED448')) {
            $this->markTestSkipped('Ed448 keys require PHP 8.4 or later with OpenSSL Ed448 support.');
        }
    }

    /**
     * @throws Throwable
     */
    public function test_with_valid_key_file_it_should_pass()
    {
        $this->requireEd448Support();

        $key = new Ed448PrivateKey(__DIR__ . '/../../../assets/keys/ed448-private.pem');
        $this->assertNotNull($key->getResource());
    }

    /**
     * @throws Throwable
     */
    public function test_with_valid_key_string_it_should_pass()
    {
        $this->requireEd448Support();

        $key = new Ed448PrivateKey(file_get_contents(__DIR__ . '/../../../assets/keys/ed448-private.pem'));
        $this->assertNotNull($key->getResource());
    }

    /**
     * @throws Throwable
     */
    public function test_id()
    {
        $this->requireEd448Support();

        $key = new Ed448PrivateKey(__DIR__ . '/../../../assets/keys/ed448-private.pem', '', 'id-1');
        $this->assertEquals('id-1', $key->getId());
    }

    /**
     * @throws Throwable
     */
    public function test_with_invalid_key_path_it_should_fail()
    {
        $this->requireEd448Support();

        $this->expectException(InvalidKeyException::class);
        new Ed448PrivateKey('Invalid Key!');
    }

    /**
     * @throws Throwable
     */
    public function test_with_invalid_key_file_it_should_fail()
    {
        $this->requireEd448Support();

        $this->expectException(InvalidKeyException::class);
        new Ed448PrivateKey(__DIR__ . '/../../../assets/file.empty');
    }

    /**
     * The exception carries the underlying OpenSSL error explaining why the key was rejected.
     *
     * @throws Throwable
     */
    public function test_with_invalid_key_it_should_carry_the_openssl_error()
    {
        $this->requireEd448Support();

        try {
            new Ed448PrivateKey('Invalid Key!');
            $this->fail('An InvalidKeyException was expected.');
        } catch (InvalidKeyException $e) {
            $this->assertStringStartsWith('error:', $e->getMessage());
        }
    }

    /**
     * @return array<string, array{0: string}>
     */
    public function keysOfOtherTypes(): array
    {
        return [
            'RSA' => ['rsa-private.pem'],
            'ECDSA' => ['ecdsa256-private.pem'],
            'X448' => ['x448-private.pem'],
        ];
    }

    /**
     * OpenSSL uses the algorithm of the key it is given, so any other key would work under the `Ed448` name.
     *
     * @dataProvider keysOfOtherTypes
     * @throws Throwable
     */
    public function test_with_a_key_of_another_type_it_should_fail(string $keyFile)
    {
        $this->requireEd448Support();

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('The key is not an Ed448 key.');
        new Ed448PrivateKey(__DIR__ . '/../../../assets/keys/' . $keyFile);
    }

    /**
     * On runtimes without Ed448 support (PHP below 8.4), construction fails fast with a clear message.
     *
     * @throws Throwable
     */
    public function test_without_ed448_support_it_should_fail()
    {
        if (defined('OPENSSL_KEYTYPE_ED448')) {
            $this->markTestSkipped('This environment supports Ed448 keys.');
        }

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('Ed448 keys require PHP 8.4 or later with OpenSSL Ed448 support.');
        new Ed448PrivateKey(__DIR__ . '/../../../assets/keys/ed448-private.pem');
    }
}
