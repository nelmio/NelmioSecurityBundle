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
use PHPUnit\Framework\TestCase;

class ContentSecurityPolicyParserTest extends TestCase
{
    /**
     * @dataProvider keywordsProvider
     */
    public function testQuotesKeywords(string $source, string $expected): void
    {
        $parser = new ContentSecurityPolicyParser();

        $sourceList = [$source];
        $result = $parser->parseSourceList($sourceList);
        $this->assertSame($expected, $result, 'CSP parser should quote CSP keywords');
    }

    /**
     * @group legacy
     */
    public function testUnsafeAllowRedirectsKeywordIsDeprecated(): void
    {
        $parser = new ContentSecurityPolicyParser();
        $result = null;

        $deprecations = $this->collectDeprecations(static function () use ($parser, &$result): void {
            $result = $parser->parseSourceList(['self', 'unsafe-allow-redirects'], 'form-action');
        });

        $this->assertSame("'self' 'unsafe-allow-redirects'", $result);
        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "unsafe-allow-redirects" CSP keyword is deprecated and will not be quoted anymore in 4.0: it belonged to the "navigate-to" directive, which was removed from the Content Security Policy specification.',
        ], $deprecations);
    }

    public function testNoDeprecationForTheOtherKeywords(): void
    {
        $parser = new ContentSecurityPolicyParser();

        $this->assertSame([], $this->collectDeprecations(static function () use ($parser): void {
            $parser->parseSourceList(['self', 'unsafe-inline', 'none', 'https://example.org/unsafe-allow-redirects'], 'script-src');
            $parser->parseSourceList(true, 'sandbox');
        }));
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
     * @dataProvider keywordOnlyDirectivesProvider
     *
     * @param list<string> $sourceList
     */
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

    /**
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$deprecations, &$previousHandler): bool {
            if (\E_USER_DEPRECATED === $type) {
                $deprecations[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }
}
