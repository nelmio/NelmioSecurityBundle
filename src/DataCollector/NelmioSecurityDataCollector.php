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

namespace Nelmio\SecurityBundle\DataCollector;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\ExceptionInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Nelmio\SecurityBundle\SecurityCheck\ConfigurationChecker;
use Nelmio\SecurityBundle\SecurityCheck\Finding;
use Nelmio\SecurityBundle\SecurityCheck\RouteChecker;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBagInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DataCollector;
use Symfony\Component\HttpKernel\DataCollector\DumpDataCollector;
use Symfony\Component\HttpKernel\DataCollector\LateDataCollectorInterface;

/**
 * Shows in the web profiler what the bundle did for a request: a graded review
 * of the security headers of the response, the Content Security Policy it
 * carries, the signed cookies, the CSP violation reports the request delivered,
 * and the review of the configuration that the nelmio:security:check command runs.
 *
 * @phpstan-type Settings array{
 *     features: array<string, bool>,
 *     csp: CspRestrictions,
 *     signed_cookies: list<string>,
 * }
 *
 * @phpstan-import-type CspRestrictions from SecuritySnapshot
 * @phpstan-import-type Policy from SecuritySnapshot
 * @phpstan-import-type HeaderState from SecuritySnapshot
 * @phpstan-import-type ViolationReport from SecuritySnapshot
 * @phpstan-import-type FindingData from SecuritySnapshot
 * @phpstan-import-type CspChange from SecuritySnapshot
 * @phpstan-import-type HeaderChangeData from SecuritySnapshot
 * @phpstan-import-type RawHeader from ResponseAnalyzer
 * @phpstan-import-type CookieFlags from ResponseAnalyzer
 * @phpstan-import-type Analysis from ResponseAnalyzer
 *
 * @internal
 */
final class NelmioSecurityDataCollector extends DataCollector implements LateDataCollectorInterface
{
    public const NAME = 'nelmio_security';

    /**
     * The headers this bundle sends, with the configuration section sending each.
     */
    private const HEADERS = [
        'Content-Security-Policy' => 'csp',
        'Content-Security-Policy-Report-Only' => 'csp',
        'Strict-Transport-Security' => 'forced_ssl.hsts_max_age',
        'X-Frame-Options' => 'clickjacking',
        'X-Content-Type-Options' => 'content_type.nosniff',
        'Referrer-Policy' => 'referrer_policy',
        'Permissions-Policy' => 'permissions_policy',
        'Cross-Origin-Opener-Policy' => 'cross_origin_isolation',
        'Cross-Origin-Embedder-Policy' => 'cross_origin_isolation',
        'Cross-Origin-Resource-Policy' => 'cross_origin_isolation',
        'Reporting-Endpoints' => 'reporting_endpoints',
    ];

    /**
     * Headers listed only when the response carries them.
     */
    private const OPTIONAL_HEADERS = [
        'X-Content-Security-Policy' => 'csp',
        'X-Content-Security-Policy-Report-Only' => 'csp',
        'Cross-Origin-Opener-Policy-Report-Only' => 'cross_origin_isolation',
        'Cross-Origin-Embedder-Policy-Report-Only' => 'cross_origin_isolation',
        'X-XSS-Protection' => 'xss_protection',
    ];

    /**
     * Keywords that weaken a policy.
     */
    private const UNSAFE_KEYWORDS = ["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'unsafe-allow-redirects'"];

    /**
     * @phpstan-var Settings
     */
    private array $settings;

    /**
     * @var array<mixed>
     */
    private array $config;
    private ?ParameterBagInterface $parameters;
    private ?Filter $cspReportFilter;
    private ?RequestStack $requestStack;
    private ?DumpDataCollector $dumpDataCollector;
    private RouteChecker $routeChecker;

    /**
     * The response of the last request collected, read again once the
     * listeners running after the profiler have signed its cookies.
     */
    private ?Response $response = null;

    /**
     * @var Analysis|null
     */
    private ?array $analysis = null;

    /**
     * @param array<mixed> $config the processed configuration of the bundle, without the secret of the signed cookies
     *
     * @phpstan-param Settings $settings
     */
    public function __construct(
        array $settings,
        array $config,
        ?ParameterBagInterface $parameters = null,
        ?Filter $cspReportFilter = null,
        ?RequestStack $requestStack = null,
        ?DumpDataCollector $dumpDataCollector = null,
        ?RouteChecker $routeChecker = null
    ) {
        $this->settings = $settings;
        $this->config = $config;
        $this->parameters = $parameters;
        $this->cspReportFilter = $cspReportFilter;
        $this->requestStack = $requestStack;
        $this->dumpDataCollector = $dumpDataCollector;
        $this->routeChecker = $routeChecker ?? new RouteChecker();
    }

    public function collect(Request $request, Response $response, ?\Throwable $exception = null): void
    {
        $mainRequest = null === $this->requestStack || $request === $this->requestStack->getMainRequest();

        $snapshot = new SecuritySnapshot();
        $snapshot->mainRequest = $mainRequest;
        $snapshot->secure = $request->isSecure();
        $snapshot->redirect = $response->isRedirection();
        $snapshot->host = $request->getHost();
        $snapshot->contentType = $response->headers->get('Content-Type');
        $snapshot->exposePhp = filter_var(\ini_get('expose_php'), \FILTER_VALIDATE_BOOLEAN);
        $snapshot->rawHeaders = self::collectRawHeaders($response);
        $snapshot->cookies = self::collectCookies($response);
        $snapshot->features = $this->settings['features'];
        $snapshot->cspRestrictions = $this->settings['csp'];
        $snapshot->headers = $this->collectHeaders($request, $response, $mainRequest);
        $snapshot->policies = [
            'enforce' => self::parsePolicies($response->headers->all('content-security-policy')),
            'report' => self::parsePolicies($response->headers->all('content-security-policy-report-only')),
        ];
        if ([] === $snapshot->policies['enforce'] && [] === $snapshot->policies['report']) {
            $snapshot->cspSkipReason = $this->explainMissingPolicy($request, $response, $mainRequest);
        }
        $snapshot->cspChanges = $mainRequest ? $this->collectCspChanges($request) : [];
        $snapshot->headerChanges = $mainRequest ? $this->collectHeaderChanges($request) : [];
        $snapshot->signedCookieNames = $this->settings['signed_cookies'];
        $snapshot->rejectedCookies = $mainRequest ? $this->collectRejectedCookies($request) : [];
        $snapshot->reports = $this->collectReports($request);
        $snapshot->findings = array_map(
            static fn (Finding $finding): array => $finding->toArray(),
            Finding::sortBySeverity(array_merge(
                (new ConfigurationChecker())->check($this->config, $this->getSessionOptions()),
                $this->checkRoute($request, $mainRequest)
            ))
        );

        $this->data = ['snapshot' => $snapshot];
        $this->response = $mainRequest ? $response : null;
        $this->analysis = null;
    }

    /**
     * The signed cookie listener runs after the profiler: the cookies of the
     * response are only signed now.
     */
    public function lateCollect(): void
    {
        if (null === $this->response) {
            return;
        }

        $issued = [];
        foreach ($this->response->headers->getCookies() as $cookie) {
            if (self::isSigned($cookie->getName(), $this->settings['signed_cookies'])) {
                $issued[$cookie->getName()] = true;
            }
        }

        $snapshot = $this->getSnapshot();
        $snapshot->issuedCookies = array_keys($issued);
        // The session and signed cookies are only set now
        $snapshot->cookies = self::collectCookies($this->response);
        $this->response = null;
        $this->analysis = null;
    }

    public function getName(): string
    {
        return self::NAME;
    }

    public function reset(): void
    {
        $this->data = [];
        $this->response = null;
        $this->analysis = null;
    }

    /**
     * The grade of the security headers of the response, and their weaknesses.
     *
     * @return Analysis
     */
    public function getAnalysis(): array
    {
        if (null === $this->analysis) {
            $snapshot = $this->getSnapshot();
            $this->analysis = (new ResponseAnalyzer())->analyze(
                $snapshot->rawHeaders,
                $snapshot->cookies,
                $snapshot->secure,
                $snapshot->redirect,
                $snapshot->features['forced_ssl.hsts_max_age'] ?? false,
                $snapshot->exposePhp
            );
        }

        return $this->analysis;
    }

    /**
     * @return list<RawHeader>
     */
    public function getRawHeaders(): array
    {
        return $this->getSnapshot()->rawHeaders;
    }

    /**
     * @return list<CookieFlags>
     */
    public function getCookies(): array
    {
        return $this->getSnapshot()->cookies;
    }

    /**
     * What the bundle did with the given header, null when the bundle does not send it.
     *
     * @return HeaderState|null
     */
    public function getHeaderState(string $name): ?array
    {
        foreach ($this->getHeaders() as $header) {
            if (0 === strcasecmp($header['name'], $name)) {
                return $header;
            }
        }

        return null;
    }

    public function isMainRequest(): bool
    {
        return $this->getSnapshot()->mainRequest;
    }

    public function getHost(): string
    {
        return $this->getSnapshot()->host;
    }

    public function getContentType(): ?string
    {
        return $this->getSnapshot()->contentType;
    }

    public function isFeatureEnabled(string $feature): bool
    {
        return $this->getSnapshot()->features[$feature] ?? false;
    }

    /**
     * @return CspRestrictions
     */
    public function getCspRestrictions(): array
    {
        return $this->getSnapshot()->cspRestrictions;
    }

    /**
     * @return list<HeaderState>
     */
    public function getHeaders(): array
    {
        return $this->getSnapshot()->headers;
    }

    /**
     * @return list<HeaderState>
     */
    public function getSentHeaders(): array
    {
        return array_values(array_filter(
            $this->getHeaders(),
            static fn (array $header): bool => 'sent' === $header['state']
        ));
    }

    /**
     * @return array{enforce: list<Policy>, report: list<Policy>}
     */
    public function getPolicies(): array
    {
        return $this->getSnapshot()->policies;
    }

    /**
     * How the response is protected by a Content Security Policy.
     *
     * @return 'enforced'|'report-only'|'enforced+report-only'|'none'
     */
    public function getCspMode(): string
    {
        $policies = $this->getPolicies();

        if ([] !== $policies['enforce']) {
            return [] !== $policies['report'] ? 'enforced+report-only' : 'enforced';
        }

        return [] !== $policies['report'] ? 'report-only' : 'none';
    }

    /**
     * Why the bundle sent no policy, when it sent none.
     */
    public function getCspSkipReason(): ?string
    {
        return $this->getSnapshot()->cspSkipReason;
    }

    /**
     * The changes made to the Content Security Policy of the response, by an attribute, the
     * SecurityHeaders service or a Twig function, with their outcome in each policy.
     *
     * @return list<CspChange>
     */
    public function getCspChanges(): array
    {
        return $this->getSnapshot()->cspChanges;
    }

    /**
     * The changes made to the Permissions-Policy, X-Frame-Options and Referrer-Policy headers of
     * the response, by an attribute or the SecurityHeaders service, with their outcome.
     *
     * @return list<HeaderChangeData>
     */
    public function getHeaderChanges(): array
    {
        return $this->getSnapshot()->headerChanges;
    }

    /**
     * The sources of the given type in the policies of the response, without duplicates.
     *
     * @param 'nonce'|'hash' $type
     *
     * @return list<string>
     */
    public function getSignatures(string $type): array
    {
        $signatures = [];
        foreach ($this->getPolicies() as $policies) {
            foreach ($policies as $policy) {
                foreach ($policy as $directive) {
                    foreach ($directive['sources'] as $source) {
                        if ($type === $source['type']) {
                            $signatures[$source['value']] = true;
                        }
                    }
                }
            }
        }

        return array_keys($signatures);
    }

    /**
     * @return list<string>
     */
    public function getSignedCookieNames(): array
    {
        return $this->getSnapshot()->signedCookieNames;
    }

    /**
     * The signed cookies of the response.
     *
     * @return list<string>
     */
    public function getIssuedCookies(): array
    {
        return $this->getSnapshot()->issuedCookies;
    }

    /**
     * The cookies the browser sent that should have been signed, and were
     * dropped because their signature was missing or invalid.
     *
     * @return list<string>
     */
    public function getRejectedCookies(): array
    {
        return $this->getSnapshot()->rejectedCookies;
    }

    /**
     * The CSP violation reports the request delivered, null when the request
     * did not go to the report endpoint.
     *
     * @return array{error: string|null, items: list<ViolationReport>}|null
     */
    public function getReports(): ?array
    {
        return $this->getSnapshot()->reports;
    }

    /**
     * @return list<FindingData>
     */
    public function getFindings(): array
    {
        return $this->getSnapshot()->findings;
    }

    /**
     * @return array<string, int> the number of findings by level
     */
    public function getFindingCounts(): array
    {
        $counts = array_fill_keys(Finding::LEVELS, 0);
        foreach ($this->getFindings() as $finding) {
            $counts[$finding['level']] = ($counts[$finding['level']] ?? 0) + 1;
        }

        return $counts;
    }

    /**
     * The relaxations the attributes of the controller of the request make, as nelmio:security:check lists them.
     *
     * @return list<Finding>
     */
    private function checkRoute(Request $request, bool $mainRequest): array
    {
        $route = $request->attributes->get('_route');
        if (!$mainRequest || !\is_string($route)) {
            return [];
        }

        return $this->routeChecker->checkRoute($this->config, $route, $request->attributes->get('_controller'));
    }

    private function getSnapshot(): SecuritySnapshot
    {
        $snapshot = $this->data['snapshot'] ?? null;

        return $snapshot instanceof SecuritySnapshot ? $snapshot : new SecuritySnapshot();
    }

    /**
     * @return list<RawHeader>
     */
    private static function collectRawHeaders(Response $response): array
    {
        $headers = [];
        foreach ($response->headers->allPreserveCaseWithoutCookies() as $name => $values) {
            foreach (\is_array($values) ? $values : [] as $value) {
                if (\is_string($value)) {
                    $headers[] = ['name' => (string) $name, 'value' => $value];
                }
            }
        }

        return $headers;
    }

    /**
     * @return list<CookieFlags>
     */
    private static function collectCookies(Response $response): array
    {
        $cookies = [];
        foreach ($response->headers->getCookies() as $cookie) {
            $cookies[] = [
                'name' => $cookie->getName(),
                'secure' => $cookie->isSecure(),
                'http_only' => $cookie->isHttpOnly(),
                'same_site' => $cookie->getSameSite(),
                'cleared' => $cookie->isCleared(),
            ];
        }

        return $cookies;
    }

    /**
     * @return list<HeaderState>
     */
    private function collectHeaders(Request $request, Response $response, bool $mainRequest): array
    {
        $headers = [];
        foreach (self::HEADERS + self::OPTIONAL_HEADERS as $name => $feature) {
            /** @var list<string> $values */
            $values = array_values(array_filter($response->headers->all(strtolower($name)), 'is_string'));

            if ([] === $values) {
                if (isset(self::OPTIONAL_HEADERS[$name])) {
                    continue;
                }

                $enabled = (bool) ($this->settings['features'][$feature] ?? false);
                $headers[] = [
                    'name' => $name,
                    'values' => [],
                    'state' => $enabled ? 'not_sent' : 'disabled',
                    'feature' => $feature,
                    'hint' => $enabled ? $this->getHint($name, $request, $response, $mainRequest) : null,
                ];

                continue;
            }

            $headers[] = [
                'name' => $name,
                'values' => $values,
                'state' => 'sent',
                'feature' => $feature,
                'hint' => null,
            ];
        }

        return $headers;
    }

    /**
     * Why an enabled feature did not send its header.
     */
    private function getHint(string $header, Request $request, Response $response, bool $mainRequest): ?string
    {
        if (!$mainRequest) {
            return 'The bundle only sets headers on the main request.';
        }

        switch ($header) {
            case 'Strict-Transport-Security':
                return $request->isSecure() ? null : 'Only sent over HTTPS, as RFC 6797 requires: this request came over HTTP.';
            case 'Content-Security-Policy':
                return $response->headers->has('Content-Security-Policy-Report-Only')
                    ? 'No directive is configured under csp.enforce.'
                    : $this->explainMissingPolicy($request, $response, $mainRequest);
            case 'Content-Security-Policy-Report-Only':
                return $response->headers->has('Content-Security-Policy')
                    ? 'No directive is configured under csp.report.'
                    : $this->explainMissingPolicy($request, $response, $mainRequest);
            case 'X-Frame-Options':
                if ($response->isRedirection()) {
                    return 'Not sent on redirects.';
                }

                $changes = HeaderChanges::find($request);
                foreach (null !== $changes ? $changes->all() : [] as $change) {
                    if (HeaderChange::FRAME_OPTIONS === $change->getHeader() && HeaderChange::APPLIED === $change->getOutcome()) {
                        return \sprintf('The change made by %s removed it.', $change->getOrigin());
                    }
                }

                return 'No clickjacking.paths rule set it for this path, or an ALLOW rule removed it.';
            case 'X-Content-Type-Options':
                return $response->isRedirection() ? 'Not sent on redirects.' : null;
            case 'Permissions-Policy':
                return 'No feature is listed under permissions_policy.policies.';
            case 'Cross-Origin-Opener-Policy':
            case 'Cross-Origin-Embedder-Policy':
            case 'Cross-Origin-Resource-Policy':
                return 'No cross_origin_isolation.paths rule set it for this path.';
            default:
                return null;
        }
    }

    /**
     * @return list<CspChange>
     */
    private function collectCspChanges(Request $request): array
    {
        $changes = PolicyChanges::find($request);
        if (null === $changes) {
            return [];
        }

        // Without a policy, no listener applied the changes
        $unapplied = ($this->settings['features']['csp'] ?? false)
            ? 'Not applied: the response did not go through the Content Security Policy listener.'
            : 'The Content Security Policy is not configured (nelmio_security.csp).';

        $collected = [];
        foreach ($changes->all() as $change) {
            $outcomes = [];
            foreach ($change->getPolicies() as $policy) {
                $outcomes[$policy] = $change->getOutcomes()[$policy] ?? $unapplied;
            }

            $value = PolicyChange::ADD === $change->getOperation() ? implode(' ', $change->getSources()) : $change->getValue();

            $collected[] = [
                'origin' => $change->getOrigin(),
                'operation' => $change->getOperation(),
                'directive' => $change->getDirective(),
                'value' => true === $value ? '' : $value,
                'outcomes' => $outcomes,
            ];
        }

        return $collected;
    }

    /**
     * @return list<HeaderChangeData>
     */
    private function collectHeaderChanges(Request $request): array
    {
        $changes = HeaderChanges::find($request);
        if (null === $changes) {
            return [];
        }

        $collected = [];
        foreach ($changes->all() as $change) {
            $header = $change->getHeader();
            $feature = self::HEADERS[$header];
            // Without the feature, no listener applied the change
            $outcome = $change->getOutcome() ?? (($this->settings['features'][$feature] ?? false)
                ? \sprintf('Not applied: the response did not go through the %s listener.', $header)
                : \sprintf('The %s header is not configured (nelmio_security.%s).', $header, $feature));

            $collected[] = [
                'header' => $header,
                'change' => $change->describe(),
                'origin' => $change->getOrigin(),
                'outcome' => $outcome,
            ];
        }

        return $collected;
    }

    /**
     * Why the Content Security Policy listener sent no header.
     */
    private function explainMissingPolicy(Request $request, Response $response, bool $mainRequest): ?string
    {
        if (!($this->settings['features']['csp'] ?? false)) {
            return null;
        }

        if (!$mainRequest) {
            return 'The bundle only sets headers on the main request.';
        }

        if ($response->isRedirection()) {
            return 'Not sent on redirects.';
        }

        if (null !== $this->dumpDataCollector && $this->dumpDataCollector->getDumpsCount() > 0) {
            return 'The response contains var-dumper output, made of inline scripts and styles any policy would block.';
        }

        $restrictions = $this->settings['csp'];

        if (null !== $restrictions['request_matcher']) {
            return \sprintf('The request matcher "%s" (csp.request_matcher) did not match this request, or no directive is configured.', $restrictions['request_matcher']);
        }

        if ([] !== $restrictions['hosts'] && !\in_array($request->getHost(), $restrictions['hosts'], true)) {
            return \sprintf('The host "%s" is not listed under csp.hosts.', $request->getHost());
        }

        if ([] !== $restrictions['content_types']) {
            $contentType = $response->headers->get('Content-Type');
            $mimeType = null === $contentType ? null : trim(explode(';', $contentType, 2)[0]);

            if (null === $mimeType) {
                return 'The response has no Content-Type, while csp.content_types restricts the policy to some types.';
            }

            if (!\in_array($mimeType, $restrictions['content_types'], true)) {
                return \sprintf('The content type "%s" is not listed under csp.content_types.', $mimeType);
            }
        }

        return 'No directive is configured under csp.enforce or csp.report.';
    }

    /**
     * @param array<int|string, string|null> $headerValues
     *
     * @return list<Policy>
     */
    private static function parsePolicies(array $headerValues): array
    {
        $policies = [];
        foreach ($headerValues as $headerValue) {
            if (null === $headerValue) {
                continue;
            }

            $policy = [];
            foreach (explode(';', $headerValue) as $directive) {
                $tokens = preg_split('/\s+/', trim($directive), -1, \PREG_SPLIT_NO_EMPTY);
                if (false === $tokens || [] === $tokens) {
                    continue;
                }

                $name = strtolower(array_shift($tokens));
                $policy[] = [
                    'name' => $name,
                    'sources' => array_map(static fn (string $source): array => [
                        'value' => $source,
                        'type' => self::getSourceType($source),
                    ], $tokens),
                ];
            }

            if ([] !== $policy) {
                $policies[] = $policy;
            }
        }

        return $policies;
    }

    /**
     * @return 'keyword'|'unsafe'|'nonce'|'hash'|'source'
     */
    private static function getSourceType(string $source): string
    {
        $lower = strtolower($source);

        if (0 === strpos($lower, "'nonce-")) {
            return 'nonce';
        }

        if (1 === preg_match("/^'sha(256|384|512)-/", $lower)) {
            return 'hash';
        }

        if (\in_array($lower, self::UNSAFE_KEYWORDS, true)) {
            return 'unsafe';
        }

        if ("'" === substr($source, 0, 1)) {
            return 'keyword';
        }

        return 'source';
    }

    /**
     * The signed cookies the browser sent and the signed cookie listener dropped.
     *
     * The listener removes a cookie with a missing or invalid signature from the
     * request, while the Cookie header still lists it.
     *
     * @return list<string>
     */
    private function collectRejectedCookies(Request $request): array
    {
        $header = $request->headers->get('Cookie');
        if ([] === $this->settings['signed_cookies'] || null === $header || '' === $header) {
            return [];
        }

        $rejected = [];
        foreach (explode(';', $header) as $pair) {
            $name = trim(explode('=', $pair, 2)[0]);
            if ('' === $name) {
                continue;
            }

            // PHP turns the dots and spaces of cookie names into underscores
            $name = strtr(urldecode($name), '. ', '__');

            if (self::isSigned($name, $this->settings['signed_cookies']) && !$request->cookies->has($name)) {
                $rejected[$name] = true;
            }
        }

        return array_keys($rejected);
    }

    /**
     * @param list<string> $names
     */
    private static function isSigned(string $name, array $names): bool
    {
        return \in_array('*', $names, true) || \in_array($name, $names, true);
    }

    /**
     * @return array{error: string|null, items: list<ViolationReport>}|null
     */
    private function collectReports(Request $request): ?array
    {
        $controller = $request->attributes->get('_controller');
        if (!\is_string($controller) || 0 !== strpos($controller, 'nelmio_security.csp_reporter_controller')) {
            return null;
        }

        try {
            // the panel only shows known fields
            $reports = Report::allFromRequest($request, true);
        } catch (ExceptionInterface $e) {
            return ['error' => $e->getMessage(), 'items' => []];
        }

        $items = [];
        foreach ($reports as $report) {
            $data = $report->getData();
            $items[] = [
                'directive' => $report->getDirective(),
                'blocked_uri' => $report->getUri(),
                'document_uri' => $data['document-uri'] ?? null,
                'source_file' => $report->getSourceFile(),
                'line' => $data['line-number'] ?? null,
                'column' => $data['column-number'] ?? null,
                'sample' => $report->getScriptSample(),
                'disposition' => $data['disposition'] ?? null,
                'dismissed' => null !== $this->cspReportFilter && $this->cspReportFilter->filter($request, $report),
            ];
        }

        return ['error' => null, 'items' => $items];
    }

    /**
     * @return array<mixed>|null null when sessions are disabled
     */
    private function getSessionOptions(): ?array
    {
        if (null === $this->parameters || !$this->parameters->has('session.storage.options')) {
            return null;
        }

        $options = $this->parameters->get('session.storage.options');

        return \is_array($options) ? $options : null;
    }
}
