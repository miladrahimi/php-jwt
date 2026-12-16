<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Tests\Cryptography\Algorithms\MlDsa;

use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa44Signer;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa44Verifier;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa65Signer;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa65Verifier;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa87Signer;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa87Verifier;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPrivateKey;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPublicKey;
use MiladRahimi\Jwt\Exceptions\InvalidSignatureException;
use MiladRahimi\Jwt\Exceptions\SigningException;
use MiladRahimi\Jwt\Generator;
use MiladRahimi\Jwt\Parser;
use MiladRahimi\Jwt\Tests\TestCase;
use Throwable;

/**
 * Covers the three ML-DSA parameter sets, which share all their logic and differ only in name and signature size.
 */
class MlDsaTest extends TestCase
{
    private const KEYS = __DIR__ . '/../../../../assets/keys/';

    public function setUp(): void
    {
        parent::setUp();

        $this->requireMlDsaSupport();
    }

    /**
     * @return array<string, array{0: string, 1: int, 2: class-string, 3: class-string}>
     */
    public function algorithms(): array
    {
        return [
            'ML-DSA-44' => ['ML-DSA-44', 2420, MlDsa44Signer::class, MlDsa44Verifier::class],
            'ML-DSA-65' => ['ML-DSA-65', 3309, MlDsa65Signer::class, MlDsa65Verifier::class],
            'ML-DSA-87' => ['ML-DSA-87', 4627, MlDsa87Signer::class, MlDsa87Verifier::class],
        ];
    }

    /**
     * Returns each algorithm paired with a key that OpenSSL can sign with but that belongs to something else.
     *
     * @return array<string, array{0: class-string, 1: string, 2: string}>
     */
    public function mismatchedKeys(): array
    {
        return [
            'smaller parameter set' => [MlDsa87Signer::class, 'ML-DSA-87', 'ml-dsa-65-private.pem'],
            'larger parameter set' => [MlDsa44Signer::class, 'ML-DSA-44', 'ml-dsa-65-private.pem'],
            'Ed448 key' => [MlDsa65Signer::class, 'ML-DSA-65', 'ed448-private.pem'],
            'RSA key' => [MlDsa65Signer::class, 'ML-DSA-65', 'rsa-private.pem'],
        ];
    }

    private function privateKey(string $name): MlDsaPrivateKey
    {
        return new MlDsaPrivateKey(self::KEYS . strtolower($name) . '-private.pem', '', 'id-1');
    }

    private function publicKey(string $name): MlDsaPublicKey
    {
        return new MlDsaPublicKey(self::KEYS . strtolower($name) . '-public.pem', 'id-1');
    }

    private function drainOpenSslErrors(): void
    {
        while (openssl_error_string() !== false) {
            continue;
        }
    }

    /**
     * @dataProvider algorithms
     * @throws Throwable
     */
    public function test_signer_and_verifier_they_should_sign_and_verify_with_the_pair_key(
        string $name,
        int $signatureSize,
        string $signerClass,
        string $verifierClass
    ) {
        $signature = (new $signerClass($this->privateKey($name)))->sign('Text');
        $this->assertSame($signatureSize, strlen($signature));

        (new $verifierClass($this->publicKey($name)))->verify('Text', $signature);
    }

    /**
     * @dataProvider algorithms
     * @throws Throwable
     */
    public function test_signer_and_verifier_they_should_fail_with_different_plains(
        string $name,
        int $signatureSize,
        string $signerClass,
        string $verifierClass
    ) {
        $signature = (new $signerClass($this->privateKey($name)))->sign('Header Payload');
        $verifier = new $verifierClass($this->publicKey($name));

        $this->expectException(InvalidSignatureException::class);
        $verifier->verify('Different!', $signature);
    }

    /**
     * @dataProvider algorithms
     * @throws Throwable
     */
    public function test_generate_and_parse_the_token_header_should_declare_the_algorithm(
        string $name,
        int $signatureSize,
        string $signerClass,
        string $verifierClass
    ) {
        $jwt = (new Generator(new $signerClass($this->privateKey($name))))->generate(['id' => 666]);

        $header = json_decode(base64_decode(explode('.', $jwt)[0]), true);
        $this->assertSame($name, $header['alg']);
        $this->assertSame('id-1', $header['kid']);

        $parser = new Parser(new $verifierClass($this->publicKey($name)));
        $this->assertEquals(['id' => 666], $parser->parse($jwt));
    }

    /**
     * OpenSSL would happily sign with any of these keys, yielding a token whose `alg` header is a lie.
     *
     * @dataProvider mismatchedKeys
     * @throws Throwable
     */
    public function test_sign_with_a_key_of_another_algorithm_it_should_fail(
        string $signerClass,
        string $name,
        string $keyFile
    ) {
        $signer = new $signerClass(new MlDsaPrivateKey(self::KEYS . $keyFile));

        $this->expectException(SigningException::class);
        $this->expectExceptionMessage("The private key is not an `$name` key.");
        $signer->sign('Text');
    }

    /**
     * The signature is genuine for this very key, so only the length check stands between it and acceptance.
     *
     * @throws Throwable
     */
    public function test_verify_with_a_valid_signature_of_another_parameter_set_it_should_fail()
    {
        $signature = (new MlDsa44Signer($this->privateKey('ML-DSA-44')))->sign('Text');
        $verifier = new MlDsa65Verifier($this->publicKey('ML-DSA-44'));

        $this->expectException(InvalidSignatureException::class);
        $this->expectExceptionMessage('The signature length is not valid.');
        $verifier->verify('Text', $signature);
    }

    /**
     * @throws Throwable
     */
    public function test_verify_with_an_empty_signature_it_should_fail()
    {
        $verifier = new MlDsa44Verifier($this->publicKey('ML-DSA-44'));

        $this->expectException(InvalidSignatureException::class);
        $this->expectExceptionMessage('The signature length is not valid.');
        $verifier->verify('Text', '');
    }

    /**
     * An X448 key loads fine but cannot sign, so OpenSSL fails and the exception carries its error message.
     *
     * @throws Throwable
     */
    public function test_sign_with_a_non_signing_key_it_should_carry_the_openssl_error()
    {
        $signer = new MlDsa44Signer(new MlDsaPrivateKey(self::KEYS . 'x448-private.pem'));
        $this->drainOpenSslErrors();

        $this->expectException(SigningException::class);
        $this->expectExceptionMessageMatches('/^error:/');
        $signer->sign('Text');
    }

    /**
     * The exception surfaces the pending OpenSSL error instead of the generic fallback message. The queue is
     * drained and re-seeded with a known error to make its state deterministic across platforms.
     *
     * @throws Throwable
     */
    public function test_verify_with_a_wrong_signature_it_should_carry_the_openssl_error()
    {
        $verifier = new MlDsa44Verifier($this->publicKey('ML-DSA-44'));
        $this->drainOpenSslErrors();
        openssl_pkey_get_private('not-a-valid-key');

        $this->expectException(InvalidSignatureException::class);
        $this->expectExceptionMessageMatches('/^error:/');
        $verifier->verify('Text', str_repeat("\x01", 2420));
    }

    /**
     * @dataProvider algorithms
     * @throws Throwable
     */
    public function test_set_and_get_key_name_and_kid(
        string $name,
        int $signatureSize,
        string $signerClass,
        string $verifierClass
    ) {
        $privateKey = $this->privateKey($name);
        $signer = new $signerClass($privateKey);
        $this->assertSame($privateKey, $signer->getPrivateKey());
        $this->assertSame($name, $signer->name());
        $this->assertSame('id-1', $signer->kid());

        $publicKey = $this->publicKey($name);
        $verifier = new $verifierClass($publicKey);
        $this->assertSame($publicKey, $verifier->getPublicKey());
        $this->assertSame($name, $verifier->name());
        $this->assertSame('id-1', $verifier->kid());
    }
}
