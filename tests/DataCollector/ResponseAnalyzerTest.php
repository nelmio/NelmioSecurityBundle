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

namespace Nelmio\SecurityBundle\Tests\DataCollector;

use Nelmio\SecurityBundle\DataCollector\ResponseAnalyzer;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-import-type CookieFlags from ResponseAnalyzer
 * @phpstan-import-type Analysis from ResponseAnalyzer
 */
final class ResponseAnalyzerTest extends TestCase
{
    private const STRONG = [
        'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
        'Content-Security-Policy' => "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; base-uri 'none'",
        'X-Frame-Options' => 'DENY',
        'X-Content-Type-Options' => 'nosniff',
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
        'Permissions-Policy' => 'camera=()',
    ];

    public function testAStrongResponseGetsAPlus(): void
    {
        $analysis = $this->analyze(self::STRONG);

        $this->assertSame('A+', $analysis['grade']);
        $this->assertFalse($analysis['capped']);
        $this->assertSame([], $analysis['warnings']);
        $this->assertSame(
            ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy'],
            array_column($analysis['headers'], 'name')
        );
        $this->assertSame(['present'], array_values(array_unique(array_column($analysis['headers'], 'state'))));
        $this->assertSame('DENY', $analysis['headers'][2]['value']);
        $this->assertSame('csp.enforce', $analysis['headers'][1]['option']);
    }

    /**
     * @dataProvider provideGrades
     *
     * @param list<string> $removed
     */
    public function testTheGradeDependsOnTheMissingHeaders(string $expected, array $removed): void
    {
        $headers = self::STRONG;
        foreach ($removed as $name) {
            unset($headers[$name]);
        }

        $analysis = $this->analyze($headers);

        $this->assertSame($expected, $analysis['grade']);
        $this->assertSame($removed, array_column(array_filter($analysis['headers'], static fn (array $header): bool => 'missing' === $header['state']), 'name'));
    }

    public static function provideGrades(): iterable
    {
        yield 'one missing' => ['B', ['Permissions-Policy']];
        yield 'two missing' => ['C', ['X-Frame-Options', 'Permissions-Policy']];
        yield 'three missing' => ['D', ['X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy']];
        yield 'four missing' => ['E', ['Content-Security-Policy', 'X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy']];
        yield 'five missing' => ['F', ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy']];
        yield 'none sent' => ['F', ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']];
    }

    public function testWarningsCapTheGradeAtA(): void
    {
        $analysis = $this->analyze(['Content-Security-Policy' => "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'"] + self::STRONG);

        $this->assertSame('A', $analysis['grade']);
        $this->assertTrue($analysis['capped']);
    }

    public function testInformationDoesNotCapTheGrade(): void
    {
        $analysis = $this->analyze(['Strict-Transport-Security' => 'max-age=31536000'] + self::STRONG);

        $this->assertSame('A+', $analysis['grade']);
        $this->assertSame([['level' => 'info', 'header' => 'Strict-Transport-Security', 'message' => 'includeSubDomains is not set: the subdomains can still be reached over HTTP.']], $analysis['warnings']);
    }

    public function testRedirectsAreNotGraded(): void
    {
        $analysis = $this->analyze([], [], true, true);

        $this->assertNull($analysis['grade']);
        $this->assertFalse($analysis['capped']);
    }

    public function testHstsCountsOverHttpWhenTheBundleSendsItOverHttps(): void
    {
        $headers = self::STRONG;
        unset($headers['Strict-Transport-Security']);

        $analysis = $this->analyze($headers, [], false, false, true);
        $this->assertSame('https_only', $analysis['headers'][0]['state']);
        $this->assertSame('A+', $analysis['grade']);
        $this->assertSame(['HTTPS'], array_column($analysis['warnings'], 'header'));
        $this->assertSame('info', $analysis['warnings'][0]['level']);

        $analysis = $this->analyze($headers, [], false, false, false);
        $this->assertSame('missing', $analysis['headers'][0]['state']);
        $this->assertSame('B', $analysis['grade']);

        // Over HTTPS, the header has to be there
        $analysis = $this->analyze($headers, [], true, false, true);
        $this->assertSame('missing', $analysis['headers'][0]['state']);
    }

    public function testFrameAncestorsCoversXFrameOptions(): void
    {
        $headers = ['Content-Security-Policy' => "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"] + self::STRONG;
        unset($headers['X-Frame-Options']);

        $analysis = $this->analyze($headers);

        $this->assertSame('present', $analysis['headers'][2]['state']);
        $this->assertSame("frame-ancestors 'self'", $analysis['headers'][2]['value']);
        $this->assertSame('A+', $analysis['grade']);
    }

    public function testTheUpcomingHeadersAreNotGraded(): void
    {
        $analysis = $this->analyze(['Cross-Origin-Opener-Policy' => 'same-origin'] + self::STRONG);

        $this->assertSame(
            ['Cross-Origin-Opener-Policy' => 'present', 'Cross-Origin-Embedder-Policy' => 'missing', 'Cross-Origin-Resource-Policy' => 'missing'],
            array_column($analysis['upcoming'], 'state', 'name')
        );
        $this->assertSame('A+', $analysis['grade']);
    }

    /**
     * @dataProvider providePolicies
     *
     * @param array<string, string>                       $headers
     * @param list<array{0: string, 1: non-empty-string}> $expected the levels of the warnings, and how their messages start
     */
    public function testPolicyWarnings(array $headers, array $expected): void
    {
        $warnings = array_values(array_filter(
            $this->analyze($headers + self::STRONG)['warnings'],
            static fn (array $warning): bool => 'Content-Security-Policy' === $warning['header']
        ));

        $this->assertCount(\count($expected), $warnings, implode("\n", array_column($warnings, 'message')));
        foreach ($expected as $i => [$level, $start]) {
            $this->assertSame($level, $warnings[$i]['level']);
            $this->assertStringStartsWith($start, $warnings[$i]['message']);
        }
    }

    public static function providePolicies(): iterable
    {
        $strict = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'";

        yield 'strict' => [['Content-Security-Policy' => $strict], []];
        yield 'unsafe-inline without nonce' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'"],
            [['warning', "script-src allows 'unsafe-inline' without a nonce or a hash"]],
        ];
        yield 'unsafe-inline next to a hash' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src 'self' 'unsafe-inline' 'sha256-abc='; object-src 'none'; base-uri 'none'"],
            [['info', "script-src allows 'unsafe-inline' next to nonces or hashes"]],
        ];
        yield 'unsafe-inline next to strict-dynamic' => [
            ['Content-Security-Policy' => "script-src 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'"],
            [['info', "script-src allows 'unsafe-inline' next to nonces or hashes"]],
        ];
        yield 'script-src-elem takes precedence' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src 'unsafe-inline'; script-src-elem 'self'; object-src 'none'; base-uri 'none'"],
            [],
        ];
        yield 'unsafe-eval' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src 'self' 'UNSAFE-EVAL'; object-src 'none'; base-uri 'none'"],
            [['warning', "script-src allows 'unsafe-eval'"]],
        ];
        yield 'wildcard' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src https:; object-src 'none'; base-uri 'none'"],
            [['warning', 'script-src allows scripts from any host']],
        ];
        yield 'no script restriction' => [
            ['Content-Security-Policy' => "img-src 'self'; object-src 'none'; base-uri 'none'"],
            [['warning', 'The policy does not restrict scripts']],
        ];
        yield 'inline styles' => [
            ['Content-Security-Policy' => "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'"],
            [['info', "style-src allows 'unsafe-inline'"]],
        ];
        yield 'plugins' => [
            ['Content-Security-Policy' => "default-src 'self'; base-uri 'none'"],
            [['info', "object-src is not 'none'"]],
        ];
        yield 'base-uri' => [
            ['Content-Security-Policy' => "default-src 'none'"],
            [['info', 'base-uri is not set']],
        ];
        yield 'a directive repeated in the policy is ignored' => [
            ['Content-Security-Policy' => "default-src 'self'; script-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'"],
            [],
        ];
    }

    public function testAWeaknessOfOnePolicyIsCoveredByAnother(): void
    {
        $headers = [
            ['name' => 'Content-Security-Policy', 'value' => "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'"],
            ['name' => 'Content-Security-Policy', 'value' => "script-src 'self'; object-src 'none'; base-uri 'none'"],
        ];

        $warnings = (new ResponseAnalyzer())->analyze($headers, [], true, false, false, false)['warnings'];

        $this->assertSame([], array_values(array_filter($warnings, static fn (array $warning): bool => 'Content-Security-Policy' === $warning['header'])));
    }

    public function testAReportOnlyPolicyBlocksNothing(): void
    {
        $headers = self::STRONG;
        unset($headers['Content-Security-Policy']);

        $analysis = $this->analyze(['Content-Security-Policy-Report-Only' => "default-src 'self'"] + $headers);

        $this->assertSame('missing', $analysis['headers'][1]['state']);
        $this->assertContains(
            ['level' => 'warning', 'header' => 'Content-Security-Policy', 'message' => 'The policy is only sent as Content-Security-Policy-Report-Only: browsers report the violations, and block nothing.'],
            $analysis['warnings']
        );
    }

    /**
     * @dataProvider provideOtherHeaders
     *
     * @param array<string, string> $headers
     * @param list<string>          $expected the levels and headers of the warnings, as "level header"
     */
    public function testHeaderWarnings(array $headers, array $expected, bool $exposePhp = false): void
    {
        $warnings = $this->analyze($headers + self::STRONG, [], true, false, false, $exposePhp)['warnings'];

        $this->assertSame($expected, array_map(static fn (array $warning): string => $warning['level'].' '.$warning['header'], $warnings));
    }

    public static function provideOtherHeaders(): iterable
    {
        yield 'HSTS without max-age' => [['Strict-Transport-Security' => 'includeSubDomains'], ['error Strict-Transport-Security']];
        yield 'short HSTS' => [['Strict-Transport-Security' => 'max-age=86400; includeSubDomains'], ['warning Strict-Transport-Security']];
        yield 'HSTS preload without subdomains' => [['Strict-Transport-Security' => 'max-age=63072000; preload'], ['warning Strict-Transport-Security', 'info Strict-Transport-Security']];
        yield 'HSTS preload' => [['Strict-Transport-Security' => 'max-age="63072000"; includeSubDomains; preload'], []];
        yield 'ALLOW-FROM' => [['X-Frame-Options' => 'ALLOW-FROM https://example.com'], ['warning X-Frame-Options']];
        yield 'invalid framing' => [['X-Frame-Options' => 'ALLOWALL'], ['warning X-Frame-Options']];
        yield 'lower-case framing' => [['X-Frame-Options' => 'sameorigin'], []];
        yield 'invalid nosniff' => [['X-Content-Type-Options' => 'sniff'], ['warning X-Content-Type-Options']];
        yield 'leaking referrer' => [['Referrer-Policy' => 'no-referrer, unsafe-url'], ['warning Referrer-Policy']];
        yield 'leaking referrer as fallback' => [['Referrer-Policy' => 'unsafe-url, strict-origin-when-cross-origin'], []];
        yield 'empty permissions' => [['Permissions-Policy' => ' '], ['info Permissions-Policy']];
        yield 'XSS auditor' => [['X-XSS-Protection' => '1; mode=block'], ['warning X-XSS-Protection']];
        yield 'XSS auditor off' => [['X-XSS-Protection' => '0'], []];
        yield 'CORS' => [['Access-Control-Allow-Origin' => '*'], ['warning Access-Control-Allow-Origin']];
        yield 'CORS for one origin' => [['Access-Control-Allow-Origin' => 'https://example.com'], []];
        yield 'powered by' => [['X-Powered-By' => 'PHP/8.4.1'], ['warning X-Powered-By']];
        yield 'powered by PHP' => [[], ['warning X-Powered-By'], true];
        yield 'powered by, once' => [['x-powered-by' => 'PHP/8.4.1'], ['warning X-Powered-By'], true];
        yield 'server version' => [['Server' => 'nginx/1.27.0'], ['info Server']];
        yield 'server' => [['Server' => 'nginx'], []];
    }

    public function testCookieWarnings(): void
    {
        $warnings = $this->analyze(self::STRONG, [
            ['name' => 'safe', 'secure' => true, 'http_only' => true, 'same_site' => 'lax', 'cleared' => false],
            ['name' => 'plain', 'secure' => false, 'http_only' => false, 'same_site' => null, 'cleared' => false],
            ['name' => 'cross_site', 'secure' => false, 'http_only' => true, 'same_site' => 'None', 'cleared' => false],
            ['name' => 'removed', 'secure' => false, 'http_only' => false, 'same_site' => null, 'cleared' => true],
        ])['warnings'];

        $this->assertSame([
            ['level' => 'error', 'header' => 'Set-Cookie: cross_site', 'message' => 'SameSite=None without Secure: browsers reject the cookie.'],
            ['level' => 'warning', 'header' => 'Set-Cookie: plain', 'message' => 'The cookie has no Secure attribute: it is also sent over HTTP, where the network can read it.'],
            ['level' => 'info', 'header' => 'Set-Cookie: plain', 'message' => 'The cookie has no HttpOnly attribute: scripts can read it, injected ones included.'],
            ['level' => 'info', 'header' => 'Set-Cookie: plain', 'message' => 'The cookie has no SameSite attribute: browsers that do not default to Lax send it with cross-site requests.'],
        ], $warnings);
    }

    public function testHeaderNamesAreCaseInsensitive(): void
    {
        $headers = [];
        foreach (self::STRONG as $name => $value) {
            $headers[strtolower($name)] = $value;
        }

        $this->assertSame('A+', $this->analyze($headers)['grade']);
    }

    public function testParsePolicy(): void
    {
        $this->assertSame(
            ['default-src' => ["'self'"], 'script-src' => ["'self'", "'nonce-abc'"], 'upgrade-insecure-requests' => []],
            ResponseAnalyzer::parsePolicy(" Default-Src 'self' ;script-src   'self' 'nonce-abc'; script-src *;; upgrade-insecure-requests ")
        );
    }

    /**
     * @param array<string, string> $headers
     * @param list<CookieFlags>     $cookies
     *
     * @return Analysis
     */
    private function analyze(array $headers, array $cookies = [], bool $secure = true, bool $redirect = false, bool $hstsOverHttps = false, bool $exposePhp = false): array
    {
        $raw = [];
        foreach ($headers as $name => $value) {
            $raw[] = ['name' => $name, 'value' => $value];
        }

        return (new ResponseAnalyzer())->analyze($raw, $cookies, $secure, $redirect, $hstsOverHttps, $exposePhp);
    }
}
