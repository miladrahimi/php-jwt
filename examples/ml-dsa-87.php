<?php

/**
 * ML-DSA-87 — post-quantum signatures, RFC 9964 (asymmetric: private signs, public verifies);
 * the strongest and largest parameter set (security category 5).
 * Requires PHP 8.4+ with OpenSSL 3.5+.
 *
 * Generate keys:
 *   openssl genpkey -algorithm ML-DSA-87 -out ml-dsa-87-private.pem
 *   openssl pkey -in ml-dsa-87-private.pem -pubout -out ml-dsa-87-public.pem
 *
 * Run:  php examples/ml-dsa-87.php
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa87Signer;
use MiladRahimi\Jwt\Cryptography\Algorithms\MlDsa\MlDsa87Verifier;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPrivateKey;
use MiladRahimi\Jwt\Cryptography\Keys\MlDsaPublicKey;
use MiladRahimi\Jwt\Generator;
use MiladRahimi\Jwt\Parser;

// 1) Keys — swap these for your own (PEM file path or inline PEM content).
$privateKey = new MlDsaPrivateKey(__DIR__ . '/../assets/keys/ml-dsa-87-private.pem');
$publicKey  = new MlDsaPublicKey(__DIR__ . '/../assets/keys/ml-dsa-87-public.pem');

// 2) Sign with the private key.
$signer = new MlDsa87Signer($privateKey);
$jwt = (new Generator($signer))->generate([
    'sub'  => '42',
    'name' => 'Pink Floyd',
]);
echo "Token:\n{$jwt}\n\n";

// 3) Verify with the public key.
$verifier = new MlDsa87Verifier($publicKey);
$claims = (new Parser($verifier))->parse($jwt);
echo "Verified claims:\n";
print_r($claims);
