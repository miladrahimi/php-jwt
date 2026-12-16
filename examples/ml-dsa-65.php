<?php

/**
 * ML-DSA-65 — post-quantum signatures, RFC 9964 (asymmetric: private signs, public verifies);
 * the middle parameter set (security category 3).
 * Requires PHP 8.4+ with OpenSSL 3.5+.
 *
 * Generate keys:
 *   openssl genpkey -algorithm ML-DSA-65 -out ml-dsa-65-private.pem
 *   openssl pkey -in ml-dsa-65-private.pem -pubout -out ml-dsa-65-public.pem
 *
 * Run:  php examples/ml-dsa-65.php
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa65Signer;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa65Verifier;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPrivateKey;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPublicKey;
use MiladRahimi\Jwt\Generator;
use MiladRahimi\Jwt\Parser;

// 1) Keys — swap these for your own (PEM file path or inline PEM content).
$privateKey = new MlDsaPrivateKey(__DIR__ . '/../assets/keys/ml-dsa-65-private.pem');
$publicKey  = new MlDsaPublicKey(__DIR__ . '/../assets/keys/ml-dsa-65-public.pem');

// 2) Sign with the private key.
$signer = new MlDsa65Signer($privateKey);
$jwt = (new Generator($signer))->generate([
    'sub'  => '42',
    'name' => 'Pink Floyd',
]);
echo "Token:\n{$jwt}\n\n";

// 3) Verify with the public key.
$verifier = new MlDsa65Verifier($publicKey);
$claims = (new Parser($verifier))->parse($jwt);
echo "Verified claims:\n";
print_r($claims);
