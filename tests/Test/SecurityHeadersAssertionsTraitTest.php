<?php

declare(strict_types=1);

/*
 * This file is part of the Nelmio SecurityBundle.
 *
 * (c) Nelmio <hello@nelm.io>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Nelmio\SecurityBundle\Tests\Test;

use Nelmio\SecurityBundle\Test\SecurityHeadersAssertionsTrait;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\ExpectationFailedException;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * Tests for the SecurityHeadersAssertionsTrait assertion methods.
 */
final class SecurityHeadersAssertionsTraitTest extends WebTestCase
{
    use SecurityHeadersAssertionsTrait;

    public function testAssertCrossOriginResourcePolicy(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        // The test app config sets CORP to 'cross-origin'
        static::assertCrossOriginResourcePolicy('cross-origin');
    }

    public function testAssertCrossOriginEmbedderPolicy(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        // The test app config sets COEP to 'credentialless'
        static::assertCrossOriginEmbedderPolicy('credentialless');
    }

    public function testAssertCrossOriginOpenerPolicy(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        // The test app config sets COOP to 'same-origin'
        static::assertCrossOriginOpenerPolicy('same-origin');
    }

    public function testAssertCrossOriginHeaders(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        static::assertCrossOriginHeaders('cross-origin', 'credentialless', 'same-origin');
    }

    public function testAssertContentTypeOptions(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        static::assertContentTypeOptions();
    }

    public function testAssertReferrerPolicy(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        static::assertReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin']);
    }

    public function testAssertCspHeader(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        static::assertCspHeader(['default-src', 'script-src']);
    }

    public function testAssertFrameOptions(): void
    {
        $client = static::createClient();
        $client->request('GET', '/clickjacking/deny');

        static::assertFrameOptions('DENY');
    }

    #[DataProvider('provideCrossOriginHeaderMismatches')]
    public function testAssertCrossOriginHeadersChecksEachHeader(string $corp, string $coep, string $coop, string $message): void
    {
        $client = static::createClient();
        $client->request('GET', '/admin');

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessageIsOrContains($message);

        static::assertCrossOriginHeaders($corp, $coep, $coop);
    }

    public static function provideCrossOriginHeaderMismatches(): iterable
    {
        yield 'CORP' => ['cross-origin', 'require-corp', 'same-origin', 'Cross-Origin-Resource-Policy header is "same-origin" instead of "cross-origin"'];
        yield 'COEP' => ['same-origin', 'credentialless', 'same-origin', 'Cross-Origin-Embedder-Policy header is "require-corp" instead of "credentialless"'];
        yield 'COOP' => ['same-origin', 'require-corp', 'same-origin-allow-popups', 'Cross-Origin-Opener-Policy header is "same-origin" instead of "same-origin-allow-popups"'];
    }

    public function testAssertReferrerPolicyExpectsNoReferrerThenStrictOriginWhenCrossOriginByDefault(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        static::assertReferrerPolicy();
    }

    public function testAssertIsIsolated(): void
    {
        $client = static::createClient();
        $client->request('GET', '/admin');

        static::assertIsIsolated();
    }

    public function testAssertIsIsolatedFailsWhenAHeaderIsLessStrict(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessageIsOrContains('Cross-Origin-Resource-Policy header is "cross-origin" instead of "same-origin"');

        static::assertIsIsolated();
    }

    public function testAssertStrictTransportSecurityFailsWithTheMessageGiven(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessageIsOrContains("HSTS is required\nFailed asserting that the Response has Strict-Transport-Security header properly configured.\nStrict-Transport-Security header is missing");

        static::assertStrictTransportSecurity(31536000, true, true, 'HSTS is required');
    }

    public function testAssertStrictTransportSecurityExpectsOneYearWithSubdomainsAndPreloadByDefault(): void
    {
        self::requestWithHsts('max-age=31536000; includeSubDomains; preload');

        static::assertStrictTransportSecurity();
    }

    #[DataProvider('provideHstsValuesTheDefaultsRefuse')]
    public function testAssertStrictTransportSecurityRefusesByDefault(string $value, string $issue): void
    {
        self::requestWithHsts($value);

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessageIsOrContains($issue);

        static::assertStrictTransportSecurity();
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHstsValuesTheDefaultsRefuse(): iterable
    {
        yield 'a shorter max-age' => ['max-age=31535999; includeSubDomains; preload', 'max-age should be 31536000'];
        yield 'a longer max-age' => ['max-age=31536001; includeSubDomains; preload', 'max-age should be 31536000'];
        yield 'no includeSubDomains' => ['max-age=31536000; preload', 'should include includeSubDomains'];
        yield 'no preload' => ['max-age=31536000; includeSubDomains', 'should include preload'];
    }

    /**
     * The test application does not enable forced_ssl: the header is added to the response the assertions read.
     */
    private static function requestWithHsts(string $value): void
    {
        $client = static::createClient();
        $client->request('GET', '/');
        $client->getResponse()->headers->set('Strict-Transport-Security', $value);
    }
}
