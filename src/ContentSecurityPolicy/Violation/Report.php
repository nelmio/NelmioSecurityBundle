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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy\Violation;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\InvalidPayloadException;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\MissingCspReportException;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\NoDataException;
use Symfony\Component\HttpFoundation\Request;

/**
 * @phpstan-type ReportData array{document-uri?: string, referrer?: string, blocked-uri?: string, effective-directive?: string, violated-directive?: string, original-policy?: string, disposition?: string, status-code?: int, script-sample?: string, source-file?: string, line-number?: int, column-number?: int}
 */
final class Report
{
    public const REPORTING_API_CONTENT_TYPE = 'application/reports+json';

    /**
     * The number of CSP violations read from a Reporting API batch, the following ones are left out.
     * The batch of a browser holds the violations of a page over a short time, far fewer than this, while
     * each report read is filtered, dispatched and logged: without a limit, a single request can have the
     * application write as many log entries as its body holds reports.
     */
    public const MAX_REPORTS_PER_REQUEST = 100;

    /**
     * The length, in bytes, of the request body the endpoint reads: the endpoint is public, and 1 MiB
     * leaves room for a batch of {@see MAX_REPORTS_PER_REQUEST} reports of 10 kB each. 4.0 refuses a longer
     * request without reading it.
     */
    public const MAX_BODY_LENGTH = 1048576;

    /**
     * The length, in bytes, the values of a report are cut at: the endpoint is public, and what it
     * receives is logged.
     */
    public const MAX_VALUE_LENGTH = 8192;

    /**
     * Maps the body of a Reporting API "csp-violation" report to the names
     * the deprecated report-uri payload uses.
     *
     * @see https://www.w3.org/TR/CSP3/#reporting
     */
    private const REPORTING_API_KEYS = [
        'documentURL' => 'document-uri',
        'referrer' => 'referrer',
        'blockedURL' => 'blocked-uri',
        'effectiveDirective' => 'effective-directive',
        'originalPolicy' => 'original-policy',
        'disposition' => 'disposition',
        'statusCode' => 'status-code',
        'sample' => 'script-sample',
        'sourceFile' => 'source-file',
        'lineNumber' => 'line-number',
        'columnNumber' => 'column-number',
    ];

    /**
     * The types of the Reporting API reports, other than "csp-violation", {@see allOfTypesFromRequest()} reads,
     * with the fields their specification defines in the body of the report and the type of their value.
     * A report keeps these fields under these names, when their value has this type.
     */
    private const REPORTING_API_FIELDS = [
        // https://html.spec.whatwg.org/multipage/browsers.html#queue-a-cross-origin-embedder-policy-inheritance-violation
        // https://fetch.spec.whatwg.org/#queue-a-cross-origin-embedder-policy-corp-violation-report
        'coep' => [
            'type' => 'string',
            'blockedURL' => 'string',
            'destination' => 'string',
            'disposition' => 'string',
        ],
        // https://html.spec.whatwg.org/multipage/browsers.html#coop-reporting
        'coop' => [
            'type' => 'string',
            'disposition' => 'string',
            'effectivePolicy' => 'string',
            'property' => 'string',
            'referrer' => 'string',
            'previousResponseURL' => 'string',
            'nextResponseURL' => 'string',
            'openerURL' => 'string',
            'openedWindowURL' => 'string',
            'openedWindowInitialURL' => 'string',
            'otherURL' => 'string',
            'sourceFile' => 'string',
            'lineNumber' => 'int',
            'columnNumber' => 'int',
        ],
        // https://wicg.github.io/crash-reporting/#crash-report
        'crash' => [
            'reason' => 'string',
            'stack' => 'string',
            'is_top_level' => 'bool',
            'visibility_state' => 'string',
        ],
        // https://wicg.github.io/deprecation-reporting/#deprecation-report
        'deprecation' => [
            'id' => 'string',
            'anticipatedRemoval' => 'string',
            'message' => 'string',
            'sourceFile' => 'string',
            'lineNumber' => 'int',
            'columnNumber' => 'int',
        ],
        // https://w3c.github.io/webappsec-subresource-integrity/#report-violations
        'integrity-violation' => [
            'documentURL' => 'string',
            'blockedURL' => 'string',
            'destination' => 'string',
            'reportOnly' => 'bool',
        ],
        // https://wicg.github.io/intervention-reporting/#intervention-report
        'intervention' => [
            'id' => 'string',
            'message' => 'string',
            'sourceFile' => 'string',
            'lineNumber' => 'int',
            'columnNumber' => 'int',
        ],
        // https://w3c.github.io/webappsec-permissions-policy/#reporting
        'permissions-policy-violation' => [
            'featureId' => 'string',
            'disposition' => 'string',
            'sourceFile' => 'string',
            'lineNumber' => 'int',
            'columnNumber' => 'int',
        ],
        'potential-permissions-policy-violation' => [
            'featureId' => 'string',
            'disposition' => 'string',
            'allowAttribute' => 'string',
            'srcAttribute' => 'string',
            'sourceFile' => 'string',
            'lineNumber' => 'int',
            'columnNumber' => 'int',
        ],
    ];

    private const STRING_FIELDS = [
        'document-uri',
        'referrer',
        'blocked-uri',
        'effective-directive',
        'violated-directive',
        'original-policy',
        'disposition',
        'script-sample',
        'source-file',
    ];

    private const INTEGER_FIELDS = [
        'status-code',
        'line-number',
        'column-number',
    ];

    /**
     * @var array<string, int|string>
     *
     * @phpstan-var ReportData
     */
    private array $data;

    private ?string $userAgent;

    private string $type = 'csp-violation';

    private ?string $url = null;

    /**
     * @var array<string, bool|int|string>
     */
    private array $body = [];

    /**
     * @param array<string, string> $data
     *
     * @phpstan-param ReportData $data
     */
    public function __construct(array $data = [], ?string $userAgent = null)
    {
        $this->data = $data;
        $this->userAgent = $userAgent;
    }

    /**
     * @param string|int $value
     *
     * @phpstan-template K of key-of<ReportData>
     *
     * @phpstan-param K $key
     * @phpstan-param ReportData[K] $value
     */
    public function setProperty(string $key, $value): self
    {
        if (!\is_string($value) && !\is_int($value)) {
            throw new \TypeError('Expected string or int, got '.\gettype($value));
        }
        $this->data[$key] = $value;

        return $this;
    }

    public function getDirective(): ?string
    {
        if (isset($this->data['effective-directive'])) {
            return $this->data['effective-directive'];
        }

        if (isset($this->data['violated-directive'])) {
            $parts = explode(' ', $this->data['violated-directive'], 2);

            return $parts[0];
        }

        return null;
    }

    public function getUri(): ?string
    {
        return $this->data['blocked-uri'] ?? null;
    }

    public function getScriptSample(): ?string
    {
        return $this->data['script-sample'] ?? null;
    }

    public function getDomain(): ?string
    {
        if (null === $uri = $this->getUri()) {
            return null;
        }

        $host = parse_url($uri, \PHP_URL_HOST);

        if (null !== $host && false !== $host) {
            return $host;
        }

        return strtolower($uri);
    }

    public function getScheme(): ?string
    {
        if (null === $uri = $this->getUri()) {
            return null;
        }

        if (false === $pos = strpos($uri, '://')) {
            return null;
        }

        return strtolower(substr($uri, 0, $pos));
    }

    public function isData(): bool
    {
        if (null === $uri = $this->getUri()) {
            return false;
        }

        if (0 === strpos($uri, 'data:')) {
            return true;
        }

        return 'data' === $uri;
    }

    public function getSourceFile(): ?string
    {
        return $this->data['source-file'] ?? null;
    }

    /**
     * Returns the fields of a CSP violation, named as in the payload of the report-uri directive: the
     * fields of a Reporting API "csp-violation" report are renamed to them (blockedURL becomes
     * blocked-uri, and so on). A report of another type has none: see {@see getBody()}.
     *
     * @return array<string, int|string>
     *
     * @phpstan-return ReportData
     */
    public function getData(): array
    {
        return $this->data;
    }

    public function getUserAgent(): ?string
    {
        return $this->userAgent;
    }

    /**
     * The type of the report, as the Reporting API names it: "csp-violation" for a CSP violation,
     * whatever its format, or one of the other types {@see allOfTypesFromRequest()} reads.
     */
    public function getType(): string
    {
        return $this->type;
    }

    /**
     * The URL of the document the report comes from, as the Reporting API gives it, cut at
     * {@see MAX_VALUE_LENGTH} bytes. The report-uri payload has none: its document-uri field holds it.
     */
    public function getUrl(): ?string
    {
        return $this->url;
    }

    /**
     * Returns the fields of the body of a report whose type is not "csp-violation", under the names its
     * specification gives them, e.g. blockedURL and disposition for a "coep" report. A CSP violation has
     * none: its fields are given by {@see getData()} and its getters, which return null for the other types.
     *
     * @return array<string, bool|int|string>
     */
    public function getBody(): array
    {
        return $this->body;
    }

    /**
     * Creates a report from the payload of the deprecated report-uri directive (`{"csp-report": {...}}`),
     * or from the first CSP violation of a Reporting API payload (`application/reports+json`).
     *
     * Use {@see allFromRequest()} to get every report of a Reporting API batch.
     *
     * @param bool $knownFieldsOnly whether to leave out the fields of a report-uri payload the specification does not define, see {@see allFromRequest()}
     */
    public static function fromRequest(Request $request, bool $knownFieldsOnly = false): self
    {
        $reports = self::allFromRequest($request, $knownFieldsOnly);

        if ([] === $reports) {
            throw new MissingCspReportException('Content-Security-Policy Endpoint called without any "csp-violation" report', 400);
        }

        return $reports[0];
    }

    /**
     * Creates the reports the request holds, whatever its format.
     *
     * The payload of the deprecated report-uri directive holds a single report. The Reporting API
     * (report-to directive) delivers batches, where the reports of other types are ignored, and so are
     * the CSP violations beyond the first {@see MAX_REPORTS_PER_REQUEST}.
     *
     * With $knownFieldsOnly, a report-uri payload only keeps the fields the specification defines, when they
     * have the expected type, and its values are cut at {@see MAX_VALUE_LENGTH} bytes, as those of the
     * Reporting API are. Without it the payload is kept as it was sent, which is deprecated: 4.0 always
     * reduces it, and no longer takes this argument.
     *
     * Use {@see allOfTypesFromRequest()} to get the reports of other types.
     *
     * @return list<self>
     */
    public static function allFromRequest(Request $request, bool $knownFieldsOnly = false): array
    {
        return self::readRequest($request, ['csp-violation'], $knownFieldsOnly);
    }

    /**
     * Creates the reports of the given types the request holds, whatever its format.
     *
     * Besides the CSP violations ("csp-violation"), the Reporting API sends reports of other types to the
     * same endpoints: "coep", "coop", "crash", "deprecation", "integrity-violation", "intervention",
     * "permissions-policy-violation" and "potential-permissions-policy-violation". A report of one of these
     * types only keeps the fields its specification defines in the body of the report, under the names it
     * gives them, when their value has the expected type; its string values are cut at
     * {@see MAX_VALUE_LENGTH} bytes. A CSP violation is read as {@see allFromRequest()} reads it with
     * $knownFieldsOnly, the payload of the report-uri directive included.
     *
     * The reports of the types not asked for are ignored, and so are the reports beyond the first
     * {@see MAX_REPORTS_PER_REQUEST}.
     *
     * @param list<string>|null $types the types of the reports to return, null for all of the types above
     *
     * @return list<self>
     *
     * @throws \InvalidArgumentException when a type is not one of the types above
     */
    public static function allOfTypesFromRequest(Request $request, ?array $types = null): array
    {
        $readableTypes = array_merge(['csp-violation'], array_keys(self::REPORTING_API_FIELDS));

        foreach ($types ?? [] as $type) {
            if (!\is_string($type) || !\in_array($type, $readableTypes, true)) {
                throw new \InvalidArgumentException(\sprintf('The report type "%s" cannot be read, the types read are "%s".', \is_string($type) ? $type : \gettype($type), implode('", "', $readableTypes)));
            }
        }

        return self::readRequest($request, $types ?? $readableTypes, true);
    }

    /**
     * Creates a report from the body of a Reporting API "csp-violation" report.
     *
     * The keys are renamed to the ones of the report-uri payload, so that the noise detectors,
     * the log formatters and the event listeners handle both formats alike.
     * The values that do not have the expected type are left out, the other ones and the user agent
     * are cut at {@see MAX_VALUE_LENGTH} bytes: a report of a batch brings its own user agent.
     *
     * @param array<mixed> $body
     */
    public static function fromReportingApiBody(array $body, ?string $userAgent = null): self
    {
        return self::createFromCspViolationBody($body, $userAgent, null);
    }

    /**
     * @param list<string> $types
     *
     * @return list<self>
     */
    private static function readRequest(Request $request, array $types, bool $knownFieldsOnly): array
    {
        $content = $request->getContent();

        if (\strlen($content) > self::MAX_BODY_LENGTH) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Reading a CSP report request of more than %d bytes is deprecated: 4.0 answers it with a 413 status code, without reading it. Limit the size of the request body on your web server.', self::MAX_BODY_LENGTH);
        }

        if ('' === $content) {
            throw new NoDataException('Content-Security-Policy Endpoint called without data', 411);
        }

        $json = @json_decode($content, true);

        if (\JSON_ERROR_NONE !== json_last_error()) {
            throw new InvalidPayloadException('Content-Security-Policy Endpoint called with invalid JSON data', 400);
        }

        $userAgent = $request->headers->get('User-Agent');

        if (\is_array($json) && self::isReportingApiPayload($request, $json)) {
            $reports = [];
            foreach ($json as $item) {
                if (!\is_array($item) || !\is_array($item['body'] ?? null)) {
                    continue;
                }

                $type = $item['type'] ?? null;
                if (!\is_string($type) || !\in_array($type, $types, true)) {
                    continue;
                }

                $reportUserAgent = \is_string($item['user_agent'] ?? null) ? $item['user_agent'] : $userAgent;
                $url = \is_string($item['url'] ?? null) ? self::cut($item['url']) : null;

                if ('csp-violation' === $type) {
                    $reports[] = self::createFromCspViolationBody($item['body'], $reportUserAgent, $url);
                } elseif (isset(self::REPORTING_API_FIELDS[$type])) {
                    $reports[] = self::createFromReportingApiBody($type, $item['body'], $reportUserAgent, $url);
                }

                if (self::MAX_REPORTS_PER_REQUEST === \count($reports)) {
                    break;
                }
            }

            return $reports;
        }

        if (!\is_array($json) || !isset($json['csp-report'])) {
            throw new MissingCspReportException('Content-Security-Policy Endpoint called without "csp-report" data', 400);
        }

        // A report-uri payload is a CSP violation, it is still checked when the type is not asked for
        $report = self::createFromReportUriPayload($json['csp-report'], $knownFieldsOnly, $userAgent);

        return \in_array('csp-violation', $types, true) ? [$report] : [];
    }

    /**
     * @param mixed $report
     */
    private static function createFromReportUriPayload($report, bool $knownFieldsOnly, ?string $userAgent): self
    {
        if (!\is_array($report) || [] === $report) {
            return new self();
        }

        foreach (self::STRING_FIELDS as $field) {
            if (isset($report[$field]) && !\is_string($report[$field])) {
                throw new InvalidPayloadException(\sprintf('Content-Security-Policy Endpoint called with an invalid "%s" value', $field), 400);
            }
        }

        $knownFields = self::keepKnownFields($report);

        if ($knownFieldsOnly) {
            $report = $knownFields;
        } elseif ($knownFields !== $report) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Keeping the unknown fields of a CSP report, its fields of the wrong type and its values longer than %d bytes is deprecated: 4.0 leaves these fields out and cuts these values. Set the "nelmio_security.csp.report_endpoint.known_fields_only" option to true, or pass true as the second argument of "%s::fromRequest()" and "allFromRequest()".', self::MAX_VALUE_LENGTH, self::class);
        }

        $effective = $report['effective-directive'] ?? null;

        if (null === $effective && isset($report['violated-directive'])) {
            $split = explode(' ', $report['violated-directive']);
            $effective = $split[0] ?? null;
        }

        $blocked = $report['blocked-uri'] ?? null;

        $report['effective-directive'] = $effective;
        $report['blocked-uri'] = $blocked;

        return new self($report, $userAgent);
    }

    /**
     * @param array<mixed> $body
     */
    private static function createFromCspViolationBody(array $body, ?string $userAgent, ?string $url): self
    {
        $data = [];
        foreach (self::REPORTING_API_KEYS as $apiKey => $key) {
            if (!isset($body[$apiKey])) {
                continue;
            }

            $value = $body[$apiKey];
            if (\is_string($value) && \in_array($key, self::STRING_FIELDS, true)) {
                $data[$key] = self::cut($value);
            } elseif (\is_int($value) && \in_array($key, self::INTEGER_FIELDS, true)) {
                $data[$key] = $value;
            }
        }

        if (isset($data['effective-directive'])) {
            $data['violated-directive'] = $data['effective-directive'];
        }

        /** @phpstan-var ReportData $reportData */
        $reportData = $data;

        $report = new self($reportData, null === $userAgent ? null : self::cut($userAgent));
        $report->url = $url;

        return $report;
    }

    /**
     * Creates a report of a type other than "csp-violation" from the body of a Reporting API report:
     * only the fields {@see REPORTING_API_FIELDS} lists for its type are kept, when their value has the
     * expected type, and the string values and the user agent are cut at {@see MAX_VALUE_LENGTH} bytes.
     *
     * @param key-of<self::REPORTING_API_FIELDS> $type
     * @param array<mixed>                       $body
     */
    private static function createFromReportingApiBody(string $type, array $body, ?string $userAgent, ?string $url): self
    {
        $data = [];
        foreach (self::REPORTING_API_FIELDS[$type] as $key => $valueType) {
            $value = $body[$key] ?? null;

            if ('string' === $valueType && \is_string($value)) {
                $data[$key] = self::cut($value);
            } elseif (('int' === $valueType && \is_int($value)) || ('bool' === $valueType && \is_bool($value))) {
                $data[$key] = $value;
            }
        }

        $report = new self([], null === $userAgent ? null : self::cut($userAgent));
        $report->type = $type;
        $report->url = $url;
        $report->body = $data;

        return $report;
    }

    /**
     * Returns the fields of a report-uri payload the specification defines, when they have the expected
     * type, with their values cut at {@see MAX_VALUE_LENGTH} bytes. The fields keep their order, and the
     * string fields were checked before: they hold a string or null.
     *
     * @param array<mixed> $report
     *
     * @return array<string, int|string|null>
     */
    private static function keepKnownFields(array $report): array
    {
        $known = [];
        foreach ($report as $key => $value) {
            if (\in_array($key, self::STRING_FIELDS, true)) {
                if (null === $value || \is_string($value)) {
                    $known[$key] = null === $value ? null : self::cut($value);
                }
            } elseif (\in_array($key, self::INTEGER_FIELDS, true)) {
                if (null === $value || \is_int($value)) {
                    $known[$key] = $value;
                } elseif (\is_string($value) && '' !== $value && \strlen($value) < 10 && ctype_digit($value)) {
                    $known[$key] = (int) $value;
                }
            }
        }

        return $known;
    }

    /**
     * Cuts a value at {@see MAX_VALUE_LENGTH} bytes, without leaving half a UTF-8 character behind.
     */
    private static function cut(string $value): string
    {
        if (\strlen($value) <= self::MAX_VALUE_LENGTH) {
            return $value;
        }

        $length = self::MAX_VALUE_LENGTH;
        // a continuation byte belongs to the character that starts before the cut
        while ($length > 0 && 0x80 === (\ord($value[$length]) & 0xC0)) {
            --$length;
        }

        return substr($value, 0, $length);
    }

    /**
     * @param array<mixed> $json
     */
    private static function isReportingApiPayload(Request $request, array $json): bool
    {
        if (0 === strpos((string) $request->headers->get('Content-Type'), self::REPORTING_API_CONTENT_TYPE)) {
            return true;
        }

        // The endpoint may be reached without the content type: a Reporting API payload is a list of typed reports
        if ([] === $json || array_keys($json) !== range(0, \count($json) - 1)) {
            return false;
        }

        foreach ($json as $item) {
            if (!\is_array($item) || !isset($item['type'], $item['body'])) {
                return false;
            }
        }

        return true;
    }
}
