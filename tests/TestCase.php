<?php

declare(strict_types=1);

namespace MiladRahimi\Jwt\Tests;

use MiladRahimi\Jwt\Enums\PublicClaimNames;
use Throwable;

abstract class TestCase extends \PHPUnit\Framework\TestCase
{
    protected array $sampleClaims = [];

    protected string $sampleJwt;

    /**
     * @throws Throwable
     */
    public function setUp(): void
    {
        parent::setUp();

        $this->sampleClaims = [
            PublicClaimNames::SUBJECT => 666,
            PublicClaimNames::EXPIRATION_TIME => 1573166463 + 60 * 60 * 24,
            PublicClaimNames::NOT_BEFORE => 1573166463,
            PublicClaimNames::ISSUED_AT => 1573166463,
            PublicClaimNames::ISSUER => 'Test!',
        ];

        $this->sampleJwt = join('.', [
            'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9',
            'eyJzdWIiOjY2NiwiZXhwIjoxNTczMjUyODYzLCJuYmYiOjE1NzMxNjY0NjMsImlhdCI6MTU3MzE2NjQ2MywiaXNzIjoiVGVzdCEifQ',
            'zWb5oOGhQNCf39ahmFofCRJhzWTFFPMdKrzro5XGq5U',
        ]);
    }

    /**
     * Checks whether the runtime can load and use ML-DSA keys: PHP 8.4+ (`OPENSSL_KEYTYPE_ED448` stands in for it)
     * built against OpenSSL 3.5+.
     */
    protected function supportsMlDsa(): bool
    {
        return defined('OPENSSL_KEYTYPE_ED448') && OPENSSL_VERSION_NUMBER >= 0x30500000;
    }

    protected function requireMlDsaSupport(): void
    {
        if (!$this->supportsMlDsa()) {
            $this->markTestSkipped('ML-DSA requires PHP 8.4 or later with OpenSSL 3.5 or later.');
        }
    }
}
