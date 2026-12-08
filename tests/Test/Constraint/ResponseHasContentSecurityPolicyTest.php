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

namespace Nelmio\SecurityBundle\Tests\Test\Constraint;

use Nelmio\SecurityBundle\Test\Constraint\ResponseHasContentSecurityPolicy;
use PHPUnit\Framework\ExpectationFailedException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Response;

final class ResponseHasContentSecurityPolicyTest extends TestCase
{
    use FailureMessageTrait;

    public function testMatchesWithHeader(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy();

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testMatchesWithRequiredDirectives(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(['default-src', 'script-src']);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testDoesNotMatchWithMissingDirective(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(['default-src', 'script-src']);

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testDoesNotMatchWithMissingHeader(): void
    {
        $response = new Response();

        $constraint = new ResponseHasContentSecurityPolicy();

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testDoesNotMatchWithEmptyHeader(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', '');

        $constraint = new ResponseHasContentSecurityPolicy();

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testReportOnlyHeader(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy-Report-Only', "default-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(null, true);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testReportOnlyWithRequiredDirectives(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy-Report-Only', "default-src 'self'; script-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(['default-src', 'script-src'], true);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testToStringWithoutDirectives(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy();

        $this->assertSame('has Content-Security-Policy header', $constraint->toString());
    }

    public function testToStringWithDirectives(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy(['default-src', 'script-src']);

        $this->assertSame(
            'has Content-Security-Policy header with directives: default-src, script-src',
            $constraint->toString()
        );
    }

    public function testToStringReportOnly(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy(null, true);

        $this->assertSame('has Content-Security-Policy-Report-Only header', $constraint->toString());
    }

    public function testContainsValue(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' https://example.com");

        $constraint = new ResponseHasContentSecurityPolicy(null, false, ["'self'", 'https://example.com']);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testContainsValueFails(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(null, false, ['https://example.com']);

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testNotContainsValue(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self'");

        $constraint = new ResponseHasContentSecurityPolicy(null, false, [], ["'unsafe-inline'", "'unsafe-eval'"]);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testNotContainsValueFails(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'");

        $constraint = new ResponseHasContentSecurityPolicy(null, false, [], ["'unsafe-inline'"]);

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testCombinedContainsAndNotContains(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' https://cdn.example.com");

        $constraint = new ResponseHasContentSecurityPolicy(
            ['default-src', 'script-src'],
            false,
            ["'self'", 'https://cdn.example.com'],
            ["'unsafe-inline'", "'unsafe-eval'"]
        );

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testToStringWithContains(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy(null, false, ["'self'"]);

        $this->assertSame(
            "has Content-Security-Policy header with containing: 'self'",
            $constraint->toString()
        );
    }

    public function testToStringWithNotContains(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy(null, false, [], ["'unsafe-inline'"]);

        $this->assertSame(
            "has Content-Security-Policy header with not containing: 'unsafe-inline'",
            $constraint->toString()
        );
    }

    public function testToStringWithAllOptions(): void
    {
        $constraint = new ResponseHasContentSecurityPolicy(
            ['default-src'],
            false,
            ["'self'"],
            ["'unsafe-inline'"]
        );

        $this->assertSame(
            "has Content-Security-Policy header with directives: default-src; containing: 'self'; not containing: 'unsafe-inline'",
            $constraint->toString()
        );
    }

    /**
     * @dataProvider provideHeadersWithoutTheRequiredDirective
     */
    public function testRequiredDirectiveIsNotFoundInsideAnotherName(string $header, string $directive): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', $header);

        $constraint = new ResponseHasContentSecurityPolicy([$directive]);

        $this->assertFalse($constraint->evaluate($response, '', true));

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessage('missing directives: '.$directive);

        $constraint->evaluate($response);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHeadersWithoutTheRequiredDirective(): iterable
    {
        yield 'a longer directive name' => ["default-src 'self'; script-src-elem 'self'", 'script-src'];
        yield 'another longer directive name' => ["default-src 'self'; style-src-attr 'none'", 'style-src'];
        yield 'the end of a directive name' => ["default-src 'self'; script-src 'self'", 'src'];
        yield 'a source' => ["default-src 'self'; report-uri /sandbox", 'sandbox'];
        yield 'the path of a source' => ["default-src 'self' https://example.com/script-src", 'script-src'];
    }

    /**
     * @dataProvider provideHeadersWithTheRequiredDirective
     */
    public function testRequiredDirectiveIsFound(string $header, string $directive): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', $header);

        $constraint = new ResponseHasContentSecurityPolicy([$directive]);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHeadersWithTheRequiredDirective(): iterable
    {
        yield 'next to a longer name' => ["script-src-elem 'self'; script-src 'self'", 'script-src'];
        yield 'without value' => ["default-src 'self'; upgrade-insecure-requests", 'upgrade-insecure-requests'];
        yield 'without space after the separator' => ["default-src 'self';script-src 'self'", 'script-src'];
        yield 'with spaces around' => ["default-src 'self' ;  script-src   'self' ; ", 'script-src'];
        yield 'in another case' => ["default-src 'self'; Script-Src 'self'", 'script-src'];
        yield 'required in another case' => ["default-src 'self'; script-src 'self'", 'Script-Src'];
        yield 'after an empty directive' => ["default-src 'self';; script-src 'self'", 'script-src'];
    }

    /**
     * @dataProvider provideHeadersWithoutTheRequiredValue
     */
    public function testRequiredValueIsNotFoundInsideAnotherOne(string $header, string $value): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', $header);

        $constraint = new ResponseHasContentSecurityPolicy(null, false, [$value]);

        $this->assertFalse($constraint->evaluate($response, '', true));

        $this->expectException(ExpectationFailedException::class);
        $this->expectExceptionMessage('missing values: '.$value);

        $constraint->evaluate($response);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHeadersWithoutTheRequiredValue(): iterable
    {
        yield 'a longer host' => ["default-src 'self' https://example.com.evil.test", 'https://example.com'];
        yield 'a host with a path' => ["default-src 'self' https://example.com/scripts/", 'https://example.com'];
        yield 'a longer scheme' => ['default-src https://example.com', 'https:'];
        yield 'a directive name' => ["default-src 'self'; sandbox", 'sandbox'];
        yield 'a longer keyword' => ["script-src 'self' 'strict-dynamic-x'", "'strict-dynamic'"];
    }

    /**
     * @dataProvider provideHeadersWithTheRequiredValue
     */
    public function testRequiredValueIsFound(string $header, string $value): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', $header);

        $constraint = new ResponseHasContentSecurityPolicy(null, false, [$value]);

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHeadersWithTheRequiredValue(): iterable
    {
        yield 'last value of a directive' => ["default-src 'self' https://example.com; object-src 'none'", 'https://example.com'];
        yield 'last value of the header' => ["default-src 'self' https://example.com", 'https://example.com'];
        yield 'in the second directive' => ["default-src 'none'; script-src 'self'", "'self'"];
        yield 'a scheme' => ["img-src 'self' data:", 'data:'];
        yield 'after several spaces' => ["default-src   'self'   https://example.com", 'https://example.com'];
        yield 'the value of a directive that is not a list of sources' => ["default-src 'self'; sandbox allow-scripts", 'allow-scripts'];
    }

    /**
     * @dataProvider provideHeadersWithTheForbiddenValue
     */
    public function testForbiddenValueIsStillFoundAnywhere(string $header, string $value): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', $header);

        $constraint = new ResponseHasContentSecurityPolicy(null, false, [], [$value]);

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHeadersWithTheForbiddenValue(): iterable
    {
        yield 'a keyword' => ["script-src 'self' 'unsafe-inline'", "'unsafe-inline'"];
        yield 'the beginning of a source' => ["script-src 'self' http://example.com", 'http://'];
        yield 'a wildcard inside a host' => ["script-src 'self' https://*.example.com", '*'];
    }

    /**
     * @dataProvider provideFailureMessages
     *
     * @param mixed $other
     */
    public function testFailureMessage(ResponseHasContentSecurityPolicy $constraint, $other, string $expected): void
    {
        $this->assertSame($expected, self::failureMessage($constraint, $other));
    }

    public static function provideFailureMessages(): iterable
    {
        $constraint = new ResponseHasContentSecurityPolicy();
        $failure = "Failed asserting that the Response has Content-Security-Policy header.\n";

        yield 'not a response' => [$constraint, "default-src 'self'", $failure.'Value is not a Response object'];
        yield 'header missing' => [$constraint, new Response(), $failure.'Content-Security-Policy header is missing'];
        yield 'empty header' => [
            $constraint,
            self::responseWithHeader('Content-Security-Policy', ''),
            $failure.'Content-Security-Policy header is empty',
        ];
        yield 'report-only header missing' => [
            new ResponseHasContentSecurityPolicy(null, true),
            self::responseWithHeader('Content-Security-Policy', "default-src 'self'"),
            "Failed asserting that the Response has Content-Security-Policy-Report-Only header.\nContent-Security-Policy-Report-Only header is missing",
        ];
        yield 'every check failing' => [
            new ResponseHasContentSecurityPolicy(['default-src', 'script-src', 'frame-ancestors'], false, ["'self'", 'cdn.example.org'], ["'unsafe-inline'", "'unsafe-eval'"]),
            self::responseWithHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline'"),
            "Failed asserting that the Response has Content-Security-Policy header with directives: default-src, script-src, frame-ancestors; containing: 'self', cdn.example.org; not containing: 'unsafe-inline', 'unsafe-eval'.\n".
            "Content-Security-Policy has issues: missing directives: script-src, frame-ancestors; missing values: cdn.example.org; forbidden values found: 'unsafe-inline'\n".
            "Actual header: default-src 'self' 'unsafe-inline'",
        ];
        yield 'only a forbidden value' => [
            new ResponseHasContentSecurityPolicy(['default-src'], false, ["'self'"], ["'unsafe-eval'"]),
            self::responseWithHeader('Content-Security-Policy', "default-src 'self' 'unsafe-eval'"),
            "Failed asserting that the Response has Content-Security-Policy header with directives: default-src; containing: 'self'; not containing: 'unsafe-eval'.\n".
            "Content-Security-Policy has issues: forbidden values found: 'unsafe-eval'\n".
            "Actual header: default-src 'self' 'unsafe-eval'",
        ];
    }
}
