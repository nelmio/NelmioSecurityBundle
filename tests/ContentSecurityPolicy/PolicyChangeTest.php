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

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PolicyChangeTest extends TestCase
{
    /**
     * @param string|list<string> $sources
     * @param list<string>        $expected
     */
    #[DataProvider('provideSourcesToAdd')]
    public function testAdd(string $directive, $sources, array $expected): void
    {
        $change = PolicyChange::add($directive, $sources, null, 'a test');

        $this->assertSame(PolicyChange::ADD, $change->getOperation());
        $this->assertSame($directive, $change->getDirective());
        $this->assertSame($expected, $change->getSources());
        $this->assertSame('a test', $change->getOrigin());
    }

    public static function provideSourcesToAdd(): iterable
    {
        yield 'a host' => ['frame-src', 'https://www.youtube.com', ['https://www.youtube.com']];
        yield 'a list of sources' => ['img-src', ['https://img.example.org', '*.cdn.example.org'], ['https://img.example.org', '*.cdn.example.org']];
        yield 'a subdomain wildcard with a scheme' => ['img-src', 'https://*.example.org', ['https://*.example.org']];
        yield 'a keyword is quoted' => ['img-src', 'self', ["'self'"]];
        yield 'a quoted keyword stays as it is' => ['img-src', "'self'", ["'self'"]];
        yield "'wasm-unsafe-eval'" => ['script-src', 'wasm-unsafe-eval', ["'wasm-unsafe-eval'"]];
        yield 'a hash' => ['script-src', "'sha256-xsjfFZsEAXOmvB5ZB4Y5o1ZiCqBYGQ7HxIW+R5sLWuI='", ["'sha256-xsjfFZsEAXOmvB5ZB4Y5o1ZiCqBYGQ7HxIW+R5sLWuI='"]];
        yield 'data: outside the script directives' => ['connect-src', 'data:', ['data:']];
        yield 'blob:' => ['worker-src', 'blob:', ['blob:']];
        yield 'a host with a port and a path' => ['connect-src', 'wss://live.example.org:8443/socket', ['wss://live.example.org:8443/socket']];
        yield 'a host of frame-ancestors' => ['frame-ancestors', 'https://partner.example.org', ['https://partner.example.org']];
        yield 'base-uri' => ['base-uri', 'https://static.example.org', ['https://static.example.org']];
    }

    /**
     * @param mixed $sources
     */
    #[DataProvider('provideRefusedAdditions')]
    public function testAddRefuses(string $directive, $sources, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        PolicyChange::add($directive, $sources, null, 'a test'); // @phpstan-ignore argument.type (invalid on purpose)
    }

    public static function provideRefusedAdditions(): iterable
    {
        yield 'an unknown directive' => ['frames-src', 'https://www.youtube.com', 'Unknown CSP directive "frames-src".'];
        yield 'a directive 4.0 removed' => ['prefetch-src', 'https://www.youtube.com', 'Unknown CSP directive "prefetch-src".'];
        yield 'a directive without sources' => ['sandbox', 'allow-scripts', 'The "sandbox" CSP directive does not take a list of sources'];
        yield 'a directive without value' => ['upgrade-insecure-requests', 'self', 'does not take a list of sources'];
        yield 'report-uri' => ['report-uri', '/csp/report', 'does not take a list of sources'];
        yield 'a token list' => ['webrtc', 'allow', 'does not take a list of sources'];

        foreach (['unsafe-inline', "'unsafe-inline'", "'UNSAFE-INLINE'", 'unsafe-eval', 'unsafe-hashes', "'strict-dynamic'", 'none', "'unsafe-allow-redirects'"] as $keyword) {
            yield 'the keyword '.$keyword => ['script-src', $keyword, \sprintf('"%s" cannot be added to the "script-src" CSP directive', $keyword)];
        }

        yield 'a nonce' => ['script-src', "'nonce-cmFuZG9tbm9uY2V2YWx1ZQ=='", 'a nonce must change with each response'];

        foreach (['*', 'https://*', '*:443', 'https://*:*', '*/path', 'http:', 'HTTPS:', 'ws:', 'wss:'] as $wildcard) {
            yield 'any host: '.$wildcard => ['img-src', $wildcard, 'it allows any host'];
        }

        foreach (['default-src', 'script-src', 'script-src-elem', 'script-src-attr'] as $directive) {
            yield 'data: in '.$directive => [$directive, 'DATA:', \sprintf('"data:" cannot be added to the "%s" CSP directive', $directive)];
        }

        yield 'a refused source in a list' => ['img-src', ['https://img.example.org', '*'], 'it allows any host'];
        yield 'two sources in one string' => ['img-src', 'https://img.example.org https://cdn.example.org', 'a source holds no space'];
        yield 'a semicolon' => ['img-src', 'https://img.example.org;script-src', 'a source holds no space, ";", ","'];
        yield 'a comma' => ['img-src', 'https://img.example.org,https://cdn.example.org', 'a source holds no space, ";", ","'];
        yield 'a line break' => ['img-src', "https://img.example.org\nscript-src", 'a source holds no space'];
        yield 'a control character' => ['img-src', "https://img.example.org\x00", 'or control character'];
        yield 'an empty source' => ['img-src', '', 'must be a string or a list of strings, and not empty'];
        yield 'no source' => ['img-src', [], 'must be a string or a list of strings, and not empty'];
        yield 'a map' => ['img-src', ['host' => 'https://img.example.org'], 'must be a string or a list of strings, and not empty'];
        yield 'a source that is not a string' => ['img-src', [42], 'must be a string or a list of strings, and not empty'];
        yield 'neither a string nor a list' => ['img-src', true, 'must be a string or a list of strings, and not empty'];
    }

    /**
     * @param string|list<string>|true $value
     * @param string|true              $expected
     */
    #[DataProvider('provideValuesToSet')]
    public function testSet(string $directive, $value, $expected): void
    {
        $change = PolicyChange::set($directive, $value, null, 'a test');

        $this->assertSame(PolicyChange::SET, $change->getOperation());
        $this->assertSame($expected, $change->getValue());
        $this->assertSame([], $change->getSources());
    }

    public static function provideValuesToSet(): iterable
    {
        yield 'as in the header' => ['frame-ancestors', "'self' https://partner.example.org", "'self' https://partner.example.org"];
        yield 'keywords are quoted' => ['script-src', 'self wasm-unsafe-eval', "'self' 'wasm-unsafe-eval'"];
        yield 'as a list' => ['script-src', ['self', 'https://cdn.example.org'], "'self' https://cdn.example.org"];
        yield 'spaces around the sources' => ['img-src', "  'self'   https://img.example.org ", "'self' https://img.example.org"];
        // set() writes the whole value of a directive: relaxing it that far is a decision of its own
        yield "'unsafe-inline'" => ['style-src', "'self' 'unsafe-inline'", "'self' 'unsafe-inline'"];
        yield 'any host' => ['img-src', '*', '*'];
        yield 'a directive without value' => ['upgrade-insecure-requests', true, true];
        yield 'sandbox without value' => ['sandbox', true, true];
        yield 'sandbox with tokens' => ['sandbox', 'allow-scripts allow-forms', 'allow-scripts allow-forms'];
        yield 'a keyword-only directive' => ['webrtc', 'allow', "'allow'"];
        yield 'report-uri' => ['report-uri', '/csp/report', '/csp/report'];
    }

    /**
     * @param mixed $value
     */
    #[DataProvider('provideRefusedValues')]
    public function testSetRefuses(string $directive, $value, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        PolicyChange::set($directive, $value, null, 'a test'); // @phpstan-ignore argument.type (invalid on purpose)
    }

    public static function provideRefusedValues(): iterable
    {
        yield 'an unknown directive' => ['frames-src', "'self'", 'Unknown CSP directive "frames-src".'];
        yield 'a directive 4.0 removed' => ['block-all-mixed-content', true, 'Unknown CSP directive "block-all-mixed-content".'];
        yield 'true for a directive that takes a value' => ['script-src', true, 'The "script-src" CSP directive takes a value'];
        yield 'a value for a directive that takes none' => ['upgrade-insecure-requests', 'yes', 'The "upgrade-insecure-requests" CSP directive takes no value: set it to true.'];
        yield 'a semicolon' => ['img-src', "'self'; script-src *", 'a source holds no space, ";", ","'];
        yield 'a comma' => ['img-src', "'self', script-src *", 'a source holds no space, ";", ","'];
        yield 'a line break' => ['img-src', "'self'\nscript-src *", 'a source holds no space'];
        yield 'a source with a space in a list' => ['img-src', ["'self' *"], 'a source holds no space'];
        yield 'an empty value' => ['img-src', '  ', 'must be a string or a list of strings, and not empty'];
        yield 'false' => ['sandbox', false, 'must be a string or a list of strings, and not empty'];
        yield "'unsafe-allow-redirects'" => ['script-src', "'self' 'unsafe-allow-redirects'", 'The "unsafe-allow-redirects" CSP keyword was removed'];
    }

    public function testBothPoliciesByDefault(): void
    {
        $change = PolicyChange::add('img-src', 'https://img.example.org', null, 'a test');

        $this->assertSame([PolicyChange::ENFORCE, PolicyChange::REPORT], $change->getPolicies());
        $this->assertTrue($change->concerns(PolicyChange::ENFORCE));
        $this->assertTrue($change->concerns(PolicyChange::REPORT));
    }

    /**
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $policy
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $other
     */
    #[DataProvider('providePolicies')]
    public function testOnePolicy(string $policy, string $other): void
    {
        $change = PolicyChange::set('img-src', "'self'", $policy, 'a test');

        $this->assertSame([$policy], $change->getPolicies());
        $this->assertTrue($change->concerns($policy));
        $this->assertFalse($change->concerns($other));
    }

    public static function providePolicies(): iterable
    {
        yield 'enforce' => [PolicyChange::ENFORCE, PolicyChange::REPORT];
        yield 'report' => [PolicyChange::REPORT, PolicyChange::ENFORCE];
    }

    public function testAnUnknownPolicyIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('The policy to change is "enforce", "report", or null for both, "both" given.');

        PolicyChange::add('img-src', 'https://img.example.org', 'both', 'a test');
    }

    public function testTheFirstOutcomeOfAPolicyIsKept(): void
    {
        $change = PolicyChange::add('img-src', 'https://img.example.org', PolicyChange::ENFORCE, 'a test');

        $change->setOutcome(PolicyChange::ENFORCE, 'Not sent on redirects.');
        $change->setOutcome(PolicyChange::ENFORCE, PolicyChange::APPLIED);
        // the change does not concern the report-only policy
        $change->setOutcome(PolicyChange::REPORT, PolicyChange::APPLIED);

        $this->assertSame([PolicyChange::ENFORCE => 'Not sent on redirects.'], $change->getOutcomes());
    }
}
