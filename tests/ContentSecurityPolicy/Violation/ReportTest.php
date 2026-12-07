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

    public function testFromRequestKeepsUnknownFieldsUntouched(): void
    {
        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => ['blocked-uri' => 'self', 'vendor-extension' => ['a' => 1]],
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame(['a' => 1], $report->getData()['vendor-extension'] ?? null);
    }

    public function testFromRequestUsesTheViolatedDirectiveWhenTheEffectiveOneIsMissing(): void
    {
        $report = Report::fromRequest(new Request([], [], [], [], [], [], json_encode([
            'csp-report' => ['violated-directive' => 'script-src https://example.org'],
        ], \JSON_THROW_ON_ERROR)));

        $this->assertSame('script-src', $report->getDirective());
    }
}
