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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy;

use Nelmio\SecurityBundle\ContentSecurityPolicy\ContentSecurityPolicyParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ContentSecurityPolicyParserTest extends TestCase
{
    #[DataProvider('keywordsProvider')]
    public function testQuotesKeywords(string $source, string $expected): void
    {
        $parser = new ContentSecurityPolicyParser();

        $sourceList = [$source];
        $result = $parser->parseSourceList($sourceList);
        $this->assertSame($expected, $result, 'CSP parser should quote CSP keywords');
    }

    /**
     * The keyword belonged to the "navigate-to" directive, which left the specification: it was quoted until 4.0.
     */
    public function testUnsafeAllowRedirectsIsNotAKeywordAnymore(): void
    {
        $parser = new ContentSecurityPolicyParser();

        $this->assertSame("'self' unsafe-allow-redirects", $parser->parseSourceList(['self', 'unsafe-allow-redirects'], 'form-action'));
    }

    public static function keywordsProvider(): array
    {
        return [
            ['self', "'self'"],
            ['unsafe-inline', "'unsafe-inline'"],
            ['unsafe-eval', "'unsafe-eval'"],
            ['unsafe-hashes', "'unsafe-hashes'"],
            ['strict-dynamic', "'strict-dynamic'"],
            ['report-sample', "'report-sample'"],
            ['none', "'none'"],
            ['wasm-unsafe-eval', "'wasm-unsafe-eval'"],
            ['trusted-types-eval', "'trusted-types-eval'"],
            ['inline-speculation-rules', "'inline-speculation-rules'"],
            ['allow-duplicates', "'allow-duplicates'"],
            ['hostname', 'hostname'],
            ['example.com', 'example.com'],
            ['http://example.com', 'http://example.com'],
            ['http://example.com:81', 'http://example.com:81'],
            ['https://example.com', 'https://example.com'],
        ];
    }

    /**
     * @param list<string> $sourceList
     */
    #[DataProvider('keywordOnlyDirectivesProvider')]
    public function testQuotesAllValuesOfKeywordOnlyDirectives(string $directive, array $sourceList, string $expected): void
    {
        $parser = new ContentSecurityPolicyParser();

        $this->assertSame($expected, $parser->parseSourceList($sourceList, $directive));
    }

    public static function keywordOnlyDirectivesProvider(): array
    {
        return [
            ['require-trusted-types-for', ['script'], "'script'"],
            ['require-trusted-types-for', ["'script'"], "'script'"],
            ['webrtc', ['allow'], "'allow'"],
            ['webrtc', ['block'], "'block'"],
            ['trusted-types', ['default', 'my-policy', 'allow-duplicates', 'none', '*'], "default my-policy 'allow-duplicates' 'none' *"],
            ['script-src', ['script', 'allow'], 'script allow'],
        ];
    }
}
