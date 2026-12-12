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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy\Violation;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\InvalidPayloadException;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\MissingCspReportException;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\NoDataException;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

class ReportTest extends TestCase
{
    public function testFromRequestWithoutData(): void
    {
        $this->expectException(NoDataException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called without data');

        Report::fromRequest(new Request());
    }

    public function testFromRequestWithoutReportKey(): void
    {
        $this->expectException(MissingCspReportException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called without "csp-report" data');

        Report::fromRequest(new Request([], [], [], [], [], [], '{}'));
    }

    public function testFromRequestWithInvalidJSON(): void
    {
        $this->expectException(InvalidPayloadException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called with invalid JSON data');

        Report::fromRequest(new Request([], [], [], [], [], [], 'yolo'));
    }

    public function testFromRequest(): void
    {
        $data = [
            'blocked-uri' => 'self',
            'effective-directive' => 'script-src',
            'script-sample' => 'try {  for(var lastpass_iter=0; lastpass',
        ];

        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => $data,
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame($data, $report->getData());
        $this->assertFalse($report->isData());
    }

    /**
     * @dataProvider provideMalformedFields
     *
     * @param mixed $value
     */
    public function testFromRequestRefusesAFieldOfTheWrongType(string $field, $value): void
    {
        $this->expectException(InvalidPayloadException::class);
        $this->expectExceptionMessage(\sprintf('Content-Security-Policy Endpoint called with an invalid "%s" value', $field));
        $this->expectExceptionCode(400);

        Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => [$field => $value],
        ], \JSON_THROW_ON_ERROR)));
    }

    public static function provideMalformedFields(): iterable
    {
        foreach (['document-uri', 'referrer', 'blocked-uri', 'effective-directive', 'violated-directive', 'original-policy', 'disposition', 'script-sample', 'source-file'] as $field) {
            yield $field.' as a list' => [$field, ['script-src']];
            yield $field.' as an object' => [$field, ['a' => 'b']];
            yield $field.' as an integer' => [$field, 42];
            yield $field.' as a boolean' => [$field, true];
        }
    }

    public function testFromRequestAcceptsWhatBrowsersSend(): void
    {
        $data = [
            'document-uri' => 'https://example.org/page',
            'referrer' => '',
            'violated-directive' => 'script-src-elem',
            'effective-directive' => 'script-src-elem',
            'original-policy' => "default-src 'self'; report-uri /csp/report",
            'disposition' => 'enforce',
            'blocked-uri' => 'https://example.net/script.js',
            'line-number' => 12,
            'column-number' => 3,
            'source-file' => 'https://example.org/page',
            'status-code' => 200,
            'script-sample' => '',
        ];

        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => $data,
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame($data, $report->getData());
        $this->assertSame('script-src-elem', $report->getDirective());
        $this->assertSame('example.net', $report->getDomain());
        $this->assertSame('https', $report->getScheme());
        $this->assertSame('https://example.org/page', $report->getSourceFile());
        $this->assertSame('', $report->getScriptSample());
    }

    public function testFromRequestTreatsNullFieldsAsMissing(): void
    {
        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => ['blocked-uri' => null, 'violated-directive' => null, 'source-file' => null, 'document-uri' => 'https://example.org/'],
        ], \JSON_THROW_ON_ERROR)));

        $this->assertNull($report->getDirective());
        $this->assertNull($report->getUri());
        $this->assertNull($report->getSourceFile());
    }

    /**
     * The endpoint is public: a report only carries what the specification defines, with its type.
     */
    public function testFromRequestWithKnownFieldsOnlyLeavesOutTheOtherFields(): void
    {
        $report = Report::fromRequest(self::createReportUriRequest([
            'document-uri' => 'https://example.org/page',
            'blocked-uri' => 'https://example.net/script.js',
            'effective-directive' => 'script-src-elem',
            'status-code' => 200,
            'line-number' => '12',
            'column-number' => ['a' => 1],
            'vendor-extension' => ['a' => [1, 2, 3]],
            'another-field' => 'value',
        ]), true);

        $this->assertSame([
            'document-uri' => 'https://example.org/page',
            'blocked-uri' => 'https://example.net/script.js',
            'effective-directive' => 'script-src-elem',
            'status-code' => 200,
            'line-number' => 12,
        ], $report->getData());
    }

    public function testFromRequestWithKnownFieldsOnlyKeepsWhatBrowsersSend(): void
    {
        $data = [
            'document-uri' => 'https://example.org/page',
            'referrer' => '',
            'violated-directive' => 'script-src-elem',
            'effective-directive' => 'script-src-elem',
            'original-policy' => "default-src 'self'; report-uri /csp/report",
            'disposition' => 'enforce',
            'blocked-uri' => 'https://example.net/script.js',
            'line-number' => 12,
            'column-number' => 3,
            'source-file' => 'https://example.org/page',
            'status-code' => 200,
            'script-sample' => '',
        ];

        $this->assertSame($data, Report::fromRequest(self::createReportUriRequest($data), true)->getData());
        $this->assertSame($data, Report::allFromRequest(self::createReportUriRequest($data), true)[0]->getData());
    }

    public function testFromRequestWithKnownFieldsOnlyStillRefusesAStringFieldOfTheWrongType(): void
    {
        $this->expectException(InvalidPayloadException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called with an invalid "blocked-uri" value');

        Report::fromRequest(self::createReportUriRequest(['blocked-uri' => ['a']]), true);
    }

    /**
     * @dataProvider provideLongValues
     */
    public function testFromRequestWithKnownFieldsOnlyCutsLongValues(string $value, string $expected): void
    {
        $report = Report::fromRequest(self::createReportUriRequest(['blocked-uri' => 'self', 'script-sample' => $value]), true);

        $this->assertSame($expected, $report->getScriptSample());
    }

    /**
     * @dataProvider provideLongValues
     */
    public function testReportingApiValuesAreCut(string $value, string $expected): void
    {
        $reports = Report::allFromRequest(self::createReportingApiRequest([
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline', 'sample' => $value]],
        ]));

        $this->assertSame($expected, $reports[0]->getScriptSample());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideLongValues(): iterable
    {
        yield 'short value' => ['var a = 1;', 'var a = 1;'];
        yield 'value of the maximum length' => [str_repeat('a', 8192), str_repeat('a', 8192)];
        yield 'long value' => [str_repeat('a', 20000), str_repeat('a', 8192)];
        // the cut does not leave half a character behind
        yield 'long value cut inside a character' => ['a'.str_repeat('é', 5000), 'a'.str_repeat('é', 4095)];
    }

    /**
     * Up to 3.10, a report is kept as it was sent, which is deprecated.
     *
     * @group legacy
     *
     * @dataProvider provideReportsThatChangeWithKnownFieldsOnly
     *
     * @param array<string, mixed> $data
     */
    public function testFromRequestKeepsTheReportAsSentAndReportsIt(array $data): void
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
            $report = Report::fromRequest(self::createReportUriRequest($data));
        } finally {
            restore_error_handler();
        }

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Keeping the unknown fields of a CSP report, its fields of the wrong type and its values longer than 8192 bytes is deprecated: 4.0 leaves these fields out and cuts these values. Set the "nelmio_security.csp.report_endpoint.known_fields_only" option to true, or pass true as the second argument of "Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report::fromRequest()" and "allFromRequest()".',
        ], $deprecations);
        $this->assertSame($data + ['effective-directive' => null], $report->getData());
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideReportsThatChangeWithKnownFieldsOnly(): iterable
    {
        yield 'unknown field' => [['blocked-uri' => 'self', 'another-field' => 'value']];
        yield 'unknown nested field' => [['blocked-uri' => 'self', 'vendor-extension' => ['a' => [1, 2, 3]]]];
        yield 'number of the wrong type' => [['blocked-uri' => 'self', 'status-code' => ['a' => 1]]];
        yield 'number sent as a string' => [['blocked-uri' => 'self', 'line-number' => '12']];
        yield 'long value' => [['blocked-uri' => 'self', 'script-sample' => str_repeat('a', 8193)]];
    }

    public function testFromRequestDoesNotReportWhatBrowsersSend(): void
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
            Report::fromRequest(self::createReportUriRequest([
                'document-uri' => 'https://example.org/page',
                'referrer' => '',
                'violated-directive' => 'script-src-elem',
                'effective-directive' => 'script-src-elem',
                'original-policy' => "default-src 'self'; report-uri /csp/report",
                'disposition' => 'enforce',
                'blocked-uri' => 'https://example.net/script.js',
                'line-number' => 12,
                'column-number' => 3,
                'source-file' => 'https://example.org/page',
                'status-code' => 200,
                'script-sample' => str_repeat('a', 8192),
            ]));
            Report::fromRequest(self::createReportUriRequest(['blocked-uri' => null, 'document-uri' => 'https://example.org/']));
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $deprecations);
    }

    /**
     * @group legacy
     */
    public function testFromRequestKeepsUnknownFieldsUntouched(): void
    {
        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => ['blocked-uri' => 'self', 'vendor-extension' => ['a' => 1]],
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame(['a' => 1], $report->getData()['vendor-extension'] ?? null);
    }

    /**
     * @group legacy
     */
    public function testAllFromRequestKeepsUnknownFieldsUntouchedByDefault(): void
    {
        $reports = Report::allFromRequest(self::createReportUriRequest(['blocked-uri' => 'self', 'vendor-extension' => ['a' => 1]]));

        $this->assertCount(1, $reports);
        $this->assertSame(['a' => 1], $reports[0]->getData()['vendor-extension'] ?? null);
    }

    /**
     * A number sent as a string is read when it only holds digits, and is short enough to fit an integer
     * on every platform.
     *
     * @dataProvider provideNumbersSentAsStrings
     */
    public function testFromRequestWithKnownFieldsOnlyReadsANumberSentAsAString(string $value, ?int $expected): void
    {
        $report = Report::fromRequest(self::createReportUriRequest(['blocked-uri' => 'self', 'line-number' => $value]), true);

        $this->assertSame($expected, $report->getData()['line-number'] ?? null);
    }

    /**
     * @return iterable<string, array{string, int|null}>
     */
    public static function provideNumbersSentAsStrings(): iterable
    {
        yield 'digits' => ['12', 12];
        yield 'nine digits' => ['123456789', 123456789];
        yield 'ten digits' => ['1234567890', null];
        yield 'digits followed by a letter' => ['12a', null];
        yield 'letters only' => ['abc', null];
        yield 'empty' => ['', null];
        yield 'negative' => ['-1', null];
    }

    public function testFromRequestUsesTheViolatedDirectiveWhenTheEffectiveOneIsMissing(): void
    {
        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => ['violated-directive' => 'script-src https://example.org'],
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame('script-src', $report->getDirective());
    }

    /**
     * @dataProvider provideReportingApiUserAgents
     */
    public function testUserAgentOfAReportingApiReportIsCut(string $userAgent, string $expected): void
    {
        $request = self::createReportingApiRequest([
            ['type' => 'csp-violation', 'user_agent' => $userAgent, 'body' => ['blockedURL' => 'inline']],
        ]);

        $reports = Report::allFromRequest($request);

        $this->assertCount(1, $reports);
        $this->assertSame($expected, $reports[0]->getUserAgent());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideReportingApiUserAgents(): iterable
    {
        yield 'short value' => ['Reporting UA', 'Reporting UA'];
        yield 'value of the maximum length' => [str_repeat('a', 8192), str_repeat('a', 8192)];
        yield 'one byte too long' => [str_repeat('a', 8193), str_repeat('a', 8192)];
        yield 'long value' => [str_repeat('a', 200000), str_repeat('a', 8192)];
        yield 'long value cut inside a character' => ['a'.str_repeat('é', 5000), 'a'.str_repeat('é', 4095)];
    }

    public function testUserAgentGivenWithAReportingApiBodyIsCut(): void
    {
        $report = Report::fromReportingApiBody(['blockedURL' => 'inline'], str_repeat('a', 20000));

        $this->assertSame(str_repeat('a', 8192), $report->getUserAgent());
    }

    public function testNoUserAgentWithAReportingApiBody(): void
    {
        $this->assertNull(Report::fromReportingApiBody(['blockedURL' => 'inline'])->getUserAgent());
    }

    public function testFromRequestWithReportingApiPayload(): void
    {
        $request = self::createReportingApiRequest([
            [
                'age' => 12,
                'type' => 'csp-violation',
                'url' => 'https://example.org/page',
                'user_agent' => 'Reporting UA',
                'body' => [
                    'documentURL' => 'https://example.org/page',
                    'referrer' => 'https://example.org/',
                    'blockedURL' => 'https://evil.example.com/script.js',
                    'effectiveDirective' => 'script-src-elem',
                    'originalPolicy' => "default-src 'self'; report-to csp-endpoint",
                    'disposition' => 'enforce',
                    'statusCode' => 200,
                    'sample' => 'alert(1)',
                    'sourceFile' => 'https://example.org/page',
                    'lineNumber' => 10,
                    'columnNumber' => 4,
                ],
            ],
        ]);

        $report = Report::fromRequest($request);

        $this->assertSame([
            'document-uri' => 'https://example.org/page',
            'referrer' => 'https://example.org/',
            'blocked-uri' => 'https://evil.example.com/script.js',
            'effective-directive' => 'script-src-elem',
            'original-policy' => "default-src 'self'; report-to csp-endpoint",
            'disposition' => 'enforce',
            'status-code' => 200,
            'script-sample' => 'alert(1)',
            'source-file' => 'https://example.org/page',
            'line-number' => 10,
            'column-number' => 4,
            'violated-directive' => 'script-src-elem',
        ], $report->getData());
        $this->assertSame('script-src-elem', $report->getDirective());
        $this->assertSame('https://evil.example.com/script.js', $report->getUri());
        $this->assertSame('evil.example.com', $report->getDomain());
        $this->assertSame('https', $report->getScheme());
        $this->assertSame('alert(1)', $report->getScriptSample());
        $this->assertSame('Reporting UA', $report->getUserAgent());
    }

    public function testAllFromRequestWithReportingApiBatch(): void
    {
        $request = self::createReportingApiRequest([
            ['type' => 'deprecation', 'body' => ['id' => 'foo']],
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'script-src']],
            'not a report',
            ['type' => 'csp-violation', 'body' => 'not a body'],
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'https://cdn.example.com/a.js', 'effectiveDirective' => 'script-src-elem']],
        ]);

        $reports = Report::allFromRequest($request);

        $this->assertCount(2, $reports);
        $this->assertSame('inline', $reports[0]->getUri());
        $this->assertSame('script-src', $reports[0]->getDirective());
        $this->assertSame('Batch UA', $reports[0]->getUserAgent());
        $this->assertSame('https://cdn.example.com/a.js', $reports[1]->getUri());
        $this->assertSame('script-src-elem', $reports[1]->getDirective());
    }

    public function testAllFromRequestKeepsAFullReportingApiBatch(): void
    {
        $reports = Report::allFromRequest(self::createReportingApiRequest(self::createCspViolations(100)));

        $this->assertCount(100, $reports);
        $this->assertSame('https://cdn.example.com/99.js', $reports[99]->getUri());
    }

    /**
     * Each report is dispatched and logged: a request must not have the application handle an unbounded number of them.
     */
    public function testAllFromRequestLeavesOutTheReportsBeyondTheLimit(): void
    {
        $reports = Report::allFromRequest(self::createReportingApiRequest(self::createCspViolations(250)));

        $this->assertCount(100, $reports);
        $this->assertSame('https://cdn.example.com/0.js', $reports[0]->getUri());
        $this->assertSame('https://cdn.example.com/99.js', $reports[99]->getUri());
    }

    public function testAllFromRequestDoesNotCountTheIgnoredReportsInTheLimit(): void
    {
        $batch = array_merge(
            array_fill(0, 150, ['type' => 'deprecation', 'body' => ['id' => 'foo']]),
            self::createCspViolations(100)
        );

        $reports = Report::allFromRequest(self::createReportingApiRequest($batch));

        $this->assertCount(100, $reports);
        $this->assertSame('https://cdn.example.com/99.js', $reports[99]->getUri());
    }

    public function testAllFromRequestWithReportingApiPayloadWithoutContentType(): void
    {
        $request = new Request([], [], [], [], [], [], json_encode([
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'style-src']],
        ], \JSON_THROW_ON_ERROR));

        $reports = Report::allFromRequest($request);

        $this->assertCount(1, $reports);
        $this->assertSame('style-src', $reports[0]->getDirective());
    }

    public function testFromReportingApiBodyLeavesOutTheValuesOfTheWrongType(): void
    {
        $report = Report::fromReportingApiBody([
            'blockedURL' => ['https://evil.example.com'],
            'effectiveDirective' => 12,
            'sourceFile' => null,
            'lineNumber' => '10',
            'statusCode' => 200,
            'documentURL' => 'https://example.org/',
            'unknown' => 'value',
        ]);

        $this->assertSame(['document-uri' => 'https://example.org/', 'status-code' => 200], $report->getData());
        $this->assertNull($report->getDirective());
        $this->assertNull($report->getUri());
        $this->assertNull($report->getUserAgent());
    }

    public function testFromRequestWithReportingApiBatchWithoutCspViolation(): void
    {
        $this->expectException(MissingCspReportException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called without any "csp-violation" report');

        Report::fromRequest(self::createReportingApiRequest([
            ['type' => 'deprecation', 'body' => ['id' => 'foo']],
        ]));
    }

    public function testAllFromRequestWithReportingApiBatchWithoutCspViolation(): void
    {
        $this->assertSame([], Report::allFromRequest(self::createReportingApiRequest([
            ['type' => 'deprecation', 'body' => ['id' => 'foo']],
        ])));
    }

    public function testAllFromRequestWithReportUriPayload(): void
    {
        $reports = Report::allFromRequest(new Request([], [], [], [], [], [], '{"csp-report":{"blocked-uri":"self","violated-directive":"script-src \'self\'"}}'));

        $this->assertCount(1, $reports);
        $this->assertSame('script-src', $reports[0]->getDirective());
        $this->assertSame('self', $reports[0]->getUri());
    }

    public function testAllFromRequestGivesTheTypeAndTheUrlOfACspViolation(): void
    {
        $reports = Report::allFromRequest(self::createReportingApiRequest([
            ['type' => 'csp-violation', 'url' => 'https://example.org/page', 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'script-src']],
            ['type' => 'csp-violation', 'url' => ['https://example.org/page'], 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'script-src']],
        ]));

        $this->assertCount(2, $reports);
        $this->assertSame('csp-violation', $reports[0]->getType());
        $this->assertSame('https://example.org/page', $reports[0]->getUrl());
        $this->assertSame([], $reports[0]->getBody());
        $this->assertNull($reports[1]->getUrl());
    }

    public function testAReportUriPayloadIsACspViolationWithoutUrl(): void
    {
        $report = Report::fromRequest(self::createReportUriRequest(['blocked-uri' => 'self', 'document-uri' => 'https://example.org/page']), true);

        $this->assertSame('csp-violation', $report->getType());
        $this->assertNull($report->getUrl());
        $this->assertSame([], $report->getBody());
    }

    public function testAReportBuiltFromItsDataIsACspViolation(): void
    {
        $report = new Report(['blocked-uri' => 'self']);

        $this->assertSame('csp-violation', $report->getType());
        $this->assertNull($report->getUrl());
        $this->assertSame([], $report->getBody());
        $this->assertSame('csp-violation', Report::fromReportingApiBody(['blockedURL' => 'inline'])->getType());
        $this->assertNull(Report::fromReportingApiBody(['blockedURL' => 'inline'])->getUrl());
    }

    /**
     * @param array<string, mixed>           $body
     * @param array<string, bool|int|string> $expected
     *
     * @dataProvider provideReportingApiBodies
     */
    public function testAllOfTypesFromRequestReadsTheBodyOfEachType(string $type, array $body, array $expected): void
    {
        $reports = Report::allOfTypesFromRequest(self::createReportingApiRequest([
            ['type' => $type, 'url' => 'https://example.org/page', 'age' => 12, 'user_agent' => 'Reporting UA', 'body' => $body],
        ]));

        $this->assertCount(1, $reports);
        $this->assertSame($type, $reports[0]->getType());
        $this->assertSame($expected, $reports[0]->getBody());
        $this->assertSame('https://example.org/page', $reports[0]->getUrl());
        $this->assertSame('Reporting UA', $reports[0]->getUserAgent());
        // the fields and the getters of a CSP violation are left empty
        $this->assertSame([], $reports[0]->getData());
        $this->assertNull($reports[0]->getDirective());
        $this->assertNull($reports[0]->getUri());
        $this->assertNull($reports[0]->getSourceFile());
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, array<string, bool|int|string>}>
     */
    public static function provideReportingApiBodies(): iterable
    {
        $coep = ['type' => 'corp', 'blockedURL' => 'https://cdn.example.com/a.js', 'destination' => 'script', 'disposition' => 'enforce'];
        yield 'coep, CORP violation' => ['coep', $coep, $coep];

        $coep = ['type' => 'navigation', 'blockedURL' => 'https://other.example.com/', 'disposition' => 'reporting'];
        yield 'coep, inheritance violation' => ['coep', $coep, $coep];

        $coop = [
            'type' => 'access-to-opener',
            'disposition' => 'reporting',
            'effectivePolicy' => 'same-origin',
            'property' => 'postMessage',
            'referrer' => 'https://example.org/',
            'previousResponseURL' => 'https://example.org/previous',
            'nextResponseURL' => 'https://example.org/next',
            'openerURL' => 'https://example.org/opener',
            'openedWindowURL' => 'https://example.org/opened',
            'openedWindowInitialURL' => 'https://example.org/initial',
            'otherURL' => 'https://example.org/other',
            'sourceFile' => 'https://example.org/app.js',
            'lineNumber' => 10,
            'columnNumber' => 4,
        ];
        yield 'coop' => ['coop', $coop, $coop];

        $crash = ['reason' => 'oom', 'stack' => 'at foo()', 'is_top_level' => true, 'visibility_state' => 'visible'];
        yield 'crash' => ['crash', $crash, $crash];

        $deprecation = ['id' => 'websql', 'anticipatedRemoval' => '2020-01-01', 'message' => 'WebSQL is deprecated', 'sourceFile' => 'https://example.org/app.js', 'lineNumber' => 10, 'columnNumber' => 4];
        yield 'deprecation' => ['deprecation', $deprecation, $deprecation];

        $integrity = ['documentURL' => 'https://example.org/page', 'blockedURL' => 'https://cdn.example.com/a.js', 'destination' => 'script', 'reportOnly' => false];
        yield 'integrity-violation' => ['integrity-violation', $integrity, $integrity];

        $intervention = ['id' => 'audio_no_gesture', 'message' => 'Autoplay is blocked', 'sourceFile' => 'https://example.org/app.js', 'lineNumber' => 10, 'columnNumber' => 4];
        yield 'intervention' => ['intervention', $intervention, $intervention];

        $permissions = ['featureId' => 'geolocation', 'disposition' => 'enforce', 'sourceFile' => 'https://example.org/app.js', 'lineNumber' => 10, 'columnNumber' => 4];
        yield 'permissions-policy-violation' => ['permissions-policy-violation', $permissions, $permissions];

        $potential = ['featureId' => 'camera', 'disposition' => 'report', 'allowAttribute' => 'camera', 'srcAttribute' => 'https://widget.example.com/', 'sourceFile' => 'https://example.org/app.js', 'lineNumber' => 10, 'columnNumber' => 4];
        yield 'potential-permissions-policy-violation' => ['potential-permissions-policy-violation', $potential, $potential];

        yield 'unknown fields are left out' => [
            'coep',
            ['type' => 'corp', 'blockedURL' => 'https://cdn.example.com/a.js', 'documentURL' => 'https://example.org/', 'extra' => 'value'],
            ['type' => 'corp', 'blockedURL' => 'https://cdn.example.com/a.js'],
        ];

        yield 'fields of the wrong type are left out' => [
            'deprecation',
            ['id' => ['websql'], 'message' => 12, 'sourceFile' => null, 'lineNumber' => '10', 'columnNumber' => 4.5, 'anticipatedRemoval' => ['date' => '2020-01-01']],
            [],
        ];

        yield 'a boolean field only takes a boolean' => [
            'integrity-violation',
            ['blockedURL' => 'https://cdn.example.com/a.js', 'reportOnly' => 'false'],
            ['blockedURL' => 'https://cdn.example.com/a.js'],
        ];

        yield 'an empty body' => ['crash', [], []];
    }

    /**
     * @dataProvider provideLongValues
     */
    public function testAllOfTypesFromRequestCutsTheValuesOfABody(string $value, string $expected): void
    {
        $reports = Report::allOfTypesFromRequest(self::createReportingApiRequest([
            ['type' => 'crash', 'url' => $value, 'user_agent' => $value, 'body' => ['reason' => 'oom', 'stack' => $value]],
        ]));

        $this->assertSame(['reason' => 'oom', 'stack' => $expected], $reports[0]->getBody());
        $this->assertSame($expected, $reports[0]->getUrl());
        $this->assertSame($expected, $reports[0]->getUserAgent());
    }

    public function testAllOfTypesFromRequestReadsEveryTypeByDefault(): void
    {
        $reports = Report::allOfTypesFromRequest(self::createReportingApiRequest([
            ['type' => 'coep', 'body' => ['type' => 'corp']],
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'script-src', 'unknown' => 'value']],
            ['type' => 'document-policy-violation', 'body' => ['featureId' => 'oversized-images']],
            ['type' => 'network-error', 'body' => ['type' => 'tcp.timed_out']],
            ['body' => ['type' => 'corp']],
            ['type' => ['coep'], 'body' => ['type' => 'corp']],
            ['type' => 'deprecation', 'body' => 'not a body'],
            ['type' => 'deprecation', 'body' => ['id' => 'websql']],
        ]));

        $this->assertSame(['coep', 'csp-violation', 'deprecation'], self::getTypes($reports));
        $this->assertSame(['type' => 'corp'], $reports[0]->getBody());
        $this->assertSame(['blocked-uri' => 'inline', 'effective-directive' => 'script-src', 'violated-directive' => 'script-src'], $reports[1]->getData());
        $this->assertSame('Batch UA', $reports[1]->getUserAgent());
        $this->assertSame(['id' => 'websql'], $reports[2]->getBody());
    }

    public function testAllOfTypesFromRequestOnlyReturnsTheTypesAskedFor(): void
    {
        $request = self::createReportingApiRequest([
            ['type' => 'coep', 'body' => ['type' => 'corp']],
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline']],
            ['type' => 'coop', 'body' => ['type' => 'navigation-to-response']],
            ['type' => 'deprecation', 'body' => ['id' => 'websql']],
        ]);

        $this->assertSame(['coep', 'coop'], self::getTypes(Report::allOfTypesFromRequest($request, ['coep', 'coop'])));
        $this->assertSame(['csp-violation'], self::getTypes(Report::allOfTypesFromRequest($request, ['csp-violation'])));
        $this->assertSame([], Report::allOfTypesFromRequest($request, []));
    }

    /**
     * Unlike allFromRequest() without $knownFieldsOnly, the payload is reduced without deprecation.
     */
    public function testAllOfTypesFromRequestReadsAReportUriPayloadWithItsKnownFieldsOnly(): void
    {
        $request = self::createReportUriRequest(['blocked-uri' => 'self', 'violated-directive' => "script-src 'self'", 'unknown' => 'value', 'line-number' => [12]]);

        $reports = [];
        $deprecations = self::collectDeprecations(static function () use ($request, &$reports): void {
            $reports = Report::allOfTypesFromRequest($request);
        });

        $this->assertSame([], $deprecations);
        $this->assertCount(1, $reports);
        $this->assertSame('csp-violation', $reports[0]->getType());
        $this->assertSame(['blocked-uri' => 'self', 'violated-directive' => "script-src 'self'", 'effective-directive' => 'script-src'], $reports[0]->getData());
    }

    public function testAllOfTypesFromRequestReturnsNoReportUriPayloadWhenCspViolationsAreNotAskedFor(): void
    {
        $this->assertSame([], Report::allOfTypesFromRequest(self::createReportUriRequest(['blocked-uri' => 'self']), ['coep']));
    }

    public function testAllOfTypesFromRequestStillRefusesAnInvalidReportUriPayload(): void
    {
        $this->expectException(InvalidPayloadException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called with an invalid "blocked-uri" value');

        Report::allOfTypesFromRequest(self::createReportUriRequest(['blocked-uri' => ['self']]), ['coep']);
    }

    public function testAllOfTypesFromRequestWithoutData(): void
    {
        $this->expectException(NoDataException::class);

        Report::allOfTypesFromRequest(new Request(), ['coep']);
    }

    /**
     * @param list<mixed> $types
     *
     * @dataProvider provideUnreadableTypes
     */
    public function testAllOfTypesFromRequestRefusesATypeItCannotRead(array $types, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        Report::allOfTypesFromRequest(self::createReportingApiRequest([]), $types); // @phpstan-ignore argument.type
    }

    /**
     * @return iterable<string, array{list<mixed>, string}>
     */
    public static function provideUnreadableTypes(): iterable
    {
        $readTypes = 'the types read are "csp-violation", "coep", "coop", "crash", "deprecation", "integrity-violation", "intervention", "permissions-policy-violation", "potential-permissions-policy-violation".';

        yield 'unknown type' => [['coep', 'network-error'], 'The report type "network-error" cannot be read, '.$readTypes];
        yield 'type of another case' => [['COEP'], 'The report type "COEP" cannot be read, '.$readTypes];
        yield 'not a string' => [[12], 'The report type "integer" cannot be read, '.$readTypes];
    }

    /**
     * Each report is dispatched and logged: a request must not have the application handle an unbounded number of them.
     */
    public function testAllOfTypesFromRequestLeavesOutTheReportsBeyondTheLimit(): void
    {
        $batch = [];
        for ($i = 0; $i < 150; ++$i) {
            $batch[] = ['type' => 'deprecation', 'body' => ['id' => (string) $i]];
            $batch[] = ['type' => 'csp-violation', 'body' => ['blockedURL' => \sprintf('https://cdn.example.com/%d.js', $i)]];
        }

        $reports = Report::allOfTypesFromRequest(self::createReportingApiRequest($batch));

        $this->assertCount(100, $reports);
        $this->assertSame(['id' => '49'], $reports[98]->getBody());
        $this->assertSame('https://cdn.example.com/49.js', $reports[99]->getUri());
    }

    public function testAllOfTypesFromRequestDoesNotCountTheReportsNotAskedForInTheLimit(): void
    {
        $batch = array_merge(
            array_fill(0, 150, ['type' => 'deprecation', 'body' => ['id' => 'websql']]),
            self::createCspViolations(100)
        );

        $reports = Report::allOfTypesFromRequest(self::createReportingApiRequest($batch), ['csp-violation']);

        $this->assertCount(100, $reports);
        $this->assertSame('https://cdn.example.com/99.js', $reports[99]->getUri());
    }

    public function testFromRequestWithListWhichIsNotAReportingApiPayload(): void
    {
        $this->expectException(MissingCspReportException::class);
        $this->expectExceptionMessage('Content-Security-Policy Endpoint called without "csp-report" data');

        Report::fromRequest(new Request([], [], [], [], [], [], '["no_csp"]'));
    }

    public function testTheViolatedDirectiveGivesTheDirectiveWhenTheEffectiveOneIsMissing(): void
    {
        $report = (new Report())->setProperty('violated-directive', "script-src-elem 'self' https://cdn.example.org");

        $this->assertSame('script-src-elem', $report->getDirective());

        $report->setProperty('effective-directive', 'script-src');

        $this->assertSame('script-src', $report->getDirective());
    }

    public function testAReportWithoutDirective(): void
    {
        $this->assertNull((new Report())->getDirective());
    }

    public function testAPropertyMustBeAStringOrAnInteger(): void
    {
        $value = json_decode('["https://example.org"]');

        $this->expectException(\TypeError::class);
        $this->expectExceptionMessage('Expected string or int, got array');

        (new Report())->setProperty('blocked-uri', $value); // @phpstan-ignore argument.type
    }

    public function testAnIntegerPropertyIsAccepted(): void
    {
        $report = (new Report())->setProperty('line-number', 12);

        $this->assertSame(['line-number' => 12], $report->getData());
    }

    /**
     * @dataProvider provideDataUris
     */
    public function testIsData(?string $blockedUri, bool $isData): void
    {
        $report = new Report(null === $blockedUri ? [] : ['blocked-uri' => $blockedUri]);

        $this->assertSame($isData, $report->isData());
    }

    public static function provideDataUris(): iterable
    {
        yield 'no blocked URI' => [null, false];
        yield 'a data URI' => ['data:image/png;base64,iVBORw0KGgo=', true];
        yield 'the data keyword' => ['data', true];
        yield 'a host starting with data' => ['https://data.example.org/a.png', false];
    }

    public function testTheSchemeAndAKeywordDomainAreLowercase(): void
    {
        $this->assertSame('https', (new Report(['blocked-uri' => 'HTTPS://example.org/a.js']))->getScheme());
        $this->assertSame('inline', (new Report(['blocked-uri' => 'INLINE']))->getDomain());
    }

    /**
     * Up to 3.10, a request of any size is read, which is deprecated.
     *
     * @group legacy
     *
     * @dataProvider provideOversizedBodies
     */
    public function testARequestBodyOverTheLimitIsStillReadAndReported(Request $request): void
    {
        $reports = [];
        $deprecations = self::collectDeprecations(static function () use ($request, &$reports): void {
            $reports = Report::allFromRequest($request, true);
        });

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Reading a CSP report request of more than 1048576 bytes is deprecated: 4.0 answers it with a 413 status code, without reading it. Limit the size of the request body on your web server.',
        ], $deprecations);
        $this->assertCount(1, $reports);
        $this->assertSame('self', $reports[0]->getUri());
    }

    /**
     * @return iterable<string, array{Request}>
     */
    public static function provideOversizedBodies(): iterable
    {
        yield 'report-uri, one byte too long' => [self::createPaddedRequest('{"csp-report":{"blocked-uri":"self"}}', 1048576 + 1)];
        yield 'report-uri, far too long' => [self::createPaddedRequest('{"csp-report":{"blocked-uri":"self"}}', 3 * 1048576)];

        $batch = self::createPaddedRequest('[{"type":"csp-violation","body":{"blockedURL":"self"}}]', 1048576 + 1);
        $batch->headers->set('Content-Type', Report::REPORTING_API_CONTENT_TYPE);
        yield 'Reporting API, one byte too long' => [$batch];
    }

    public function testARequestBodyOfTheMaximumLengthIsRead(): void
    {
        $request = self::createPaddedRequest('{"csp-report":{"blocked-uri":"self"}}', 1048576);
        $this->assertSame(1048576, \strlen($request->getContent()));

        $reports = [];
        $deprecations = self::collectDeprecations(static function () use ($request, &$reports): void {
            $reports = Report::allFromRequest($request, true);
        });

        $this->assertSame([], $deprecations);
        $this->assertCount(1, $reports);
        $this->assertSame('self', $reports[0]->getUri());
    }

    /**
     * @param list<Report> $reports
     *
     * @return list<string>
     */
    private static function getTypes(array $reports): array
    {
        $types = [];
        foreach ($reports as $report) {
            $types[] = $report->getType();
        }

        return $types;
    }

    /**
     * A request whose JSON body is followed by spaces, up to the given length.
     */
    private static function createPaddedRequest(string $json, int $length): Request
    {
        return new Request([], [], [], [], [], [], str_pad($json, $length));
    }

    /**
     * @return list<string>
     */
    private static function collectDeprecations(callable $callback): array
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

    /**
     * @param array<string, mixed> $report
     */
    private static function createReportUriRequest(array $report): Request
    {
        return new Request([], [], [], [], [], [], json_encode(['csp-report' => $report], \JSON_THROW_ON_ERROR));
    }

    /**
     * @return list<array{type: string, body: array<string, string>}>
     */
    private static function createCspViolations(int $count): array
    {
        $violations = [];
        for ($i = 0; $i < $count; ++$i) {
            $violations[] = ['type' => 'csp-violation', 'body' => ['blockedURL' => \sprintf('https://cdn.example.com/%d.js', $i), 'effectiveDirective' => 'script-src-elem']];
        }

        return $violations;
    }

    /**
     * @param list<mixed> $reports
     */
    private static function createReportingApiRequest(array $reports): Request
    {
        $request = new Request([], [], [], [], [], [], json_encode($reports, \JSON_THROW_ON_ERROR));
        $request->headers->set('Content-Type', Report::REPORTING_API_CONTENT_TYPE);
        $request->headers->set('User-Agent', 'Batch UA');

        return $request;
    }
}
