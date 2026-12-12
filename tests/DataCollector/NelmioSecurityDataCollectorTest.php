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

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\NoiseDetectorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Nelmio\SecurityBundle\DataCollector\NelmioSecurityDataCollector;
use Nelmio\SecurityBundle\DependencyInjection\Configuration;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Nelmio\SecurityBundle\SecurityCheck\RouteChecker;
use Nelmio\SecurityBundle\Tests\SecurityCheck\Fixtures\RelaxingController;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DumpDataCollector;

final class NelmioSecurityDataCollectorTest extends TestCase
{
    public function testItParsesThePolicies(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc' 'sha256-xyz=' https://cdn.example.com; upgrade-insecure-requests");
        $response->headers->set('Content-Security-Policy-Report-Only', "style-src 'self' 'nonce-def'; script-src 'nonce-abc'");

        $collector = $this->collect(Request::create('/'), $response);

        $this->assertSame('enforced+report-only', $collector->getCspMode());
        $this->assertSame([
            [
                ['name' => 'default-src', 'sources' => [['value' => "'self'", 'type' => 'keyword']]],
                ['name' => 'script-src', 'sources' => [
                    ['value' => "'self'", 'type' => 'keyword'],
                    ['value' => "'unsafe-inline'", 'type' => 'unsafe'],
                    ['value' => "'nonce-abc'", 'type' => 'nonce'],
                    ['value' => "'sha256-xyz='", 'type' => 'hash'],
                    ['value' => 'https://cdn.example.com', 'type' => 'source'],
                ]],
                ['name' => 'upgrade-insecure-requests', 'sources' => []],
            ],
        ], $collector->getPolicies()['enforce']);
        $this->assertSame(["'nonce-abc'", "'nonce-def'"], $collector->getSignatures('nonce'));
        $this->assertSame(["'sha256-xyz='"], $collector->getSignatures('hash'));
        $this->assertNull($collector->getCspSkipReason());
    }

    /**
     * @dataProvider provideCspModes
     *
     * @param array<string, string> $headers
     */
    public function testCspMode(string $expected, array $headers): void
    {
        $response = new Response();
        $response->headers->add($headers);

        $this->assertSame($expected, $this->collect(Request::create('/'), $response)->getCspMode());
    }

    public static function provideCspModes(): iterable
    {
        yield 'no policy' => ['none', []];
        yield 'enforced' => ['enforced', ['Content-Security-Policy' => "default-src 'self'"]];
        yield 'report only' => ['report-only', ['Content-Security-Policy-Report-Only' => "default-src 'self'"]];
        yield 'both' => ['enforced+report-only', ['Content-Security-Policy' => "default-src 'self'", 'Content-Security-Policy-Report-Only' => "script-src 'self'"]];
    }

    public function testItListsTheHeadersOfTheResponse(): void
    {
        $response = new Response();
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Content-Security-Policy', "default-src 'self'");
        $response->headers->set('Content-Security-Policy', "default-src 'self'");

        $collector = $this->collect(Request::create('http://example.com/'), $response, self::settings([
            'csp' => true,
            'content_type.nosniff' => true,
            'forced_ssl.hsts_max_age' => true,
            'clickjacking' => true,
        ]));

        $headers = array_column($collector->getHeaders(), null, 'name');
        $this->assertSame(['nosniff'], $headers['X-Content-Type-Options']['values']);
        $this->assertSame('sent', $headers['X-Content-Type-Options']['state']);
        // Listed because the response carries it
        $this->assertSame('sent', $headers['X-Content-Security-Policy']['state']);
        $this->assertArrayNotHasKey('X-XSS-Protection', $headers);

        $this->assertSame('not_sent', $headers['Strict-Transport-Security']['state']);
        $this->assertSame('Only sent over HTTPS, as RFC 6797 requires: this request came over HTTP.', $headers['Strict-Transport-Security']['hint']);
        $this->assertSame('not_sent', $headers['X-Frame-Options']['state']);
        $this->assertSame('No clickjacking.paths rule set it for this path, or an ALLOW rule removed it.', $headers['X-Frame-Options']['hint']);
        $this->assertSame('No directive is configured under csp.report.', $headers['Content-Security-Policy-Report-Only']['hint']);

        $this->assertSame('disabled', $headers['Referrer-Policy']['state']);
        $this->assertSame('referrer_policy', $headers['Referrer-Policy']['feature']);
        $this->assertNull($headers['Referrer-Policy']['hint']);

        $this->assertSame(['Content-Security-Policy', 'X-Content-Type-Options', 'X-Content-Security-Policy'], array_column($collector->getSentHeaders(), 'name'));
    }

    public function testHstsHasNoHintOverHttps(): void
    {
        $collector = $this->collect(Request::create('https://example.com/'), new Response(), self::settings(['forced_ssl.hsts_max_age' => true]));

        $headers = array_column($collector->getHeaders(), null, 'name');
        $this->assertSame('not_sent', $headers['Strict-Transport-Security']['state']);
        $this->assertNull($headers['Strict-Transport-Security']['hint']);
    }

    /**
     * @dataProvider provideHeadersAnEnabledFeatureDidNotSend
     */
    public function testItExplainsWhyAnEnabledFeatureSentNoHeader(string $header, string $feature, Response $response, ?string $hint): void
    {
        $collector = $this->collect(Request::create('https://example.com/'), $response, self::settings([$feature => true]));

        $headers = array_column($collector->getHeaders(), null, 'name');
        $this->assertSame('not_sent', $headers[$header]['state']);
        $this->assertSame($hint, $headers[$header]['hint']);
    }

    /**
     * @return iterable<string, array{string, string, Response, string|null}>
     */
    public static function provideHeadersAnEnabledFeatureDidNotSend(): iterable
    {
        yield 'Content-Security-Policy next to a report-only policy' => ['Content-Security-Policy', 'csp', new Response('', 200, ['Content-Security-Policy-Report-Only' => "default-src 'self'"]), 'No directive is configured under csp.enforce.'];
        yield 'X-Frame-Options on a redirect' => ['X-Frame-Options', 'clickjacking', new RedirectResponse('/elsewhere'), 'Not sent on redirects.'];
        yield 'X-Content-Type-Options on a redirect' => ['X-Content-Type-Options', 'content_type.nosniff', new RedirectResponse('/elsewhere'), 'Not sent on redirects.'];
        yield 'X-Content-Type-Options on a page' => ['X-Content-Type-Options', 'content_type.nosniff', new Response(), null];
        yield 'Permissions-Policy' => ['Permissions-Policy', 'permissions_policy', new Response(), 'No feature is listed under permissions_policy.policies.'];
        yield 'Cross-Origin-Opener-Policy' => ['Cross-Origin-Opener-Policy', 'cross_origin_isolation', new Response(), 'No cross_origin_isolation.paths rule set it for this path.'];
        yield 'Cross-Origin-Embedder-Policy' => ['Cross-Origin-Embedder-Policy', 'cross_origin_isolation', new Response(), 'No cross_origin_isolation.paths rule set it for this path.'];
        yield 'Cross-Origin-Resource-Policy' => ['Cross-Origin-Resource-Policy', 'cross_origin_isolation', new Response(), 'No cross_origin_isolation.paths rule set it for this path.'];
        yield 'Reporting-Endpoints' => ['Reporting-Endpoints', 'reporting_endpoints', new Response(), null];
    }

    /**
     * @dataProvider provideMissingPolicies
     *
     * @param array{hosts: list<string>, content_types: list<string>, request_matcher: string|null} $restrictions
     */
    public function testItExplainsAMissingPolicy(string $expected, Response $response, array $restrictions, int $dumps = 0): void
    {
        $dumpDataCollector = $this->createMock(DumpDataCollector::class);
        $dumpDataCollector->method('getDumpsCount')->willReturn($dumps);

        $collector = $this->collect(
            Request::create('http://example.com/'),
            $response,
            self::settings(['csp' => true], $restrictions),
            null,
            $dumpDataCollector
        );

        $this->assertSame('none', $collector->getCspMode());
        $this->assertSame($expected, $collector->getCspSkipReason());
        $this->assertSame($expected, array_column($collector->getHeaders(), 'hint', 'name')['Content-Security-Policy']);
    }

    public static function provideMissingPolicies(): iterable
    {
        $none = ['hosts' => [], 'content_types' => [], 'request_matcher' => null];
        $html = new Response('', 200, ['Content-Type' => 'text/html; charset=UTF-8']);

        yield 'redirect' => ['Not sent on redirects.', new RedirectResponse('/elsewhere'), $none];
        yield 'dumps' => ['The response contains var-dumper output, made of inline scripts and styles any policy would block.', $html, $none, 1];
        yield 'request matcher' => [
            'The request matcher "app.csp_matcher" (csp.request_matcher) did not match this request, or no directive is configured.',
            $html,
            ['hosts' => [], 'content_types' => [], 'request_matcher' => 'app.csp_matcher'],
        ];
        yield 'host' => [
            'The host "example.com" is not listed under csp.hosts.',
            $html,
            ['hosts' => ['www.example.com'], 'content_types' => [], 'request_matcher' => null],
        ];
        yield 'content type' => [
            'The content type "application/json" is not listed under csp.content_types.',
            new Response('', 200, ['Content-Type' => 'application/json']),
            ['hosts' => ['example.com'], 'content_types' => ['text/html'], 'request_matcher' => null],
        ];
        yield 'no content type' => [
            'The response has no Content-Type, while csp.content_types restricts the policy to some types.',
            new Response(),
            ['hosts' => [], 'content_types' => ['text/html'], 'request_matcher' => null],
        ];
        yield 'no directive' => [
            'No directive is configured under csp.enforce or csp.report.',
            $html,
            ['hosts' => [], 'content_types' => ['text/html'], 'request_matcher' => null],
        ];
    }

    public function testNoExplanationWhenThePolicyIsNotConfigured(): void
    {
        $collector = $this->collect(Request::create('/'), new Response());

        $this->assertNull($collector->getCspSkipReason());
        $this->assertSame('disabled', array_column($collector->getHeaders(), 'state', 'name')['Content-Security-Policy']);
    }

    public function testSubRequests(): void
    {
        $requestStack = new RequestStack();
        $requestStack->push(Request::create('/'));
        $subRequest = Request::create('/fragment', 'GET', [], ['signed' => 'value'], [], ['HTTP_COOKIE' => 'signed=value; dropped=value']);
        $requestStack->push($subRequest);

        $response = new Response();
        $collector = new NelmioSecurityDataCollector(self::settings(['csp' => true, 'referrer_policy' => true], null, ['signed', 'dropped']), [], null, null, $requestStack);
        $collector->collect($subRequest, $response);
        $response->headers->setCookie(Cookie::create('signed', 'value'));
        $collector->lateCollect();

        $this->assertFalse($collector->isMainRequest());
        $this->assertSame('The bundle only sets headers on the main request.', $collector->getCspSkipReason());
        $this->assertSame('The bundle only sets headers on the main request.', array_column($collector->getHeaders(), 'hint', 'name')['Referrer-Policy']);
        $this->assertSame([], $collector->getRejectedCookies());
        $this->assertSame([], $collector->getIssuedCookies());
    }

    public function testItListsTheChangesOfThePolicy(): void
    {
        $request = Request::create('/');
        $changes = PolicyChanges::of($request);
        $changes->add(PolicyChange::add('img-src', ['https://img.example.org', 'https://cdn.example.org'], null, 'SecurityHeaders::addCspSource() in Controller.php:12'));
        $changes->add(PolicyChange::set('upgrade-insecure-requests', true, PolicyChange::ENFORCE, '#[ContentSecurityPolicy] on Controller::show()'));
        $changes->all()[0]->setOutcome(PolicyChange::ENFORCE, PolicyChange::APPLIED);

        $collector = $this->collect($request, new Response(), self::settings(['csp' => true]));

        $this->assertSame([
            [
                'origin' => 'SecurityHeaders::addCspSource() in Controller.php:12',
                'operation' => 'add',
                'directive' => 'img-src',
                'value' => 'https://img.example.org https://cdn.example.org',
                'outcomes' => [
                    'enforce' => 'applied',
                    'report' => 'Not applied: the response did not go through the Content Security Policy listener.',
                ],
            ],
            [
                'origin' => '#[ContentSecurityPolicy] on Controller::show()',
                'operation' => 'set',
                'directive' => 'upgrade-insecure-requests',
                'value' => '',
                'outcomes' => [
                    'enforce' => 'Not applied: the response did not go through the Content Security Policy listener.',
                ],
            ],
        ], $collector->getCspChanges());
    }

    public function testTheChangesOfAPolicyThatIsNotConfigured(): void
    {
        $request = Request::create('/');
        PolicyChanges::of($request)->add(PolicyChange::add('img-src', 'https://img.example.org', PolicyChange::REPORT, 'csp_add_source() in page.html.twig'));

        $collector = $this->collect($request, new Response());

        $this->assertSame(['report' => 'The Content Security Policy is not configured (nelmio_security.csp).'], $collector->getCspChanges()[0]['outcomes']);
    }

    public function testItListsTheChangesOfTheOtherHeaders(): void
    {
        $request = Request::create('/');
        $changes = HeaderChanges::of($request);
        $changes->add(HeaderChange::frameOptions('SAMEORIGIN', '#[FrameOptions] on Controller::show()'));
        $changes->add(HeaderChange::permission('camera', ['self', 'https://meet.example.org'], 'SecurityHeaders::setPermission() in Controller.php:12'));
        $changes->add(HeaderChange::referrerPolicy(['no-referrer', 'same-origin'], '#[ReferrerPolicy] on Controller::show()'));
        $changes->all()[0]->setOutcome(HeaderChange::APPLIED);

        $collector = $this->collect($request, new Response(), self::settings(['clickjacking' => true, 'referrer_policy' => true]));

        $this->assertSame([
            [
                'header' => 'X-Frame-Options',
                'change' => 'SAMEORIGIN',
                'origin' => '#[FrameOptions] on Controller::show()',
                'outcome' => 'applied',
            ],
            [
                'header' => 'Permissions-Policy',
                'change' => 'camera=(self "https://meet.example.org")',
                'origin' => 'SecurityHeaders::setPermission() in Controller.php:12',
                'outcome' => 'The Permissions-Policy header is not configured (nelmio_security.permissions_policy).',
            ],
            [
                'header' => 'Referrer-Policy',
                'change' => 'no-referrer, same-origin',
                'origin' => '#[ReferrerPolicy] on Controller::show()',
                'outcome' => 'Not applied: the response did not go through the Referrer-Policy listener.',
            ],
        ], $collector->getHeaderChanges());
        $this->assertSame([], $collector->getCspChanges());
    }

    public function testItNamesTheChangeThatRemovedTheFrameOptions(): void
    {
        $request = Request::create('/');
        $change = HeaderChange::frameOptions('ALLOW', '#[FrameOptions] on Controller::widget()');
        HeaderChanges::of($request)->add($change);
        $change->setOutcome(HeaderChange::APPLIED);

        $collector = $this->collect($request, new Response(), self::settings(['clickjacking' => true]));

        $this->assertSame('The change made by #[FrameOptions] on Controller::widget() removed it.', array_column($collector->getHeaders(), 'hint', 'name')['X-Frame-Options']);
    }

    public function testASubRequestShowsNoChange(): void
    {
        $mainRequest = Request::create('/');
        $subRequest = Request::create('/fragment');
        PolicyChanges::of($subRequest)->add(PolicyChange::add('img-src', 'https://img.example.org', null, 'csp_add_source() in fragment.html.twig'));
        HeaderChanges::of($subRequest)->add(HeaderChange::frameOptions('DENY', '#[FrameOptions] on Fragment::show()'));
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);

        $collector = new NelmioSecurityDataCollector(self::settings(['csp' => true]), [], null, null, $requestStack);
        $collector->collect($subRequest, new Response());
        $collector->lateCollect();

        $this->assertSame([], $collector->getCspChanges());
        $this->assertSame([], $collector->getHeaderChanges());
    }

    public function testAResponseWithoutChange(): void
    {
        $collector = $this->collect(Request::create('/'), new Response(), self::settings(['csp' => true]));

        $this->assertSame([], $collector->getCspChanges());
        $this->assertSame([], $collector->getHeaderChanges());
    }

    public function testItReviewsTheRouteOfTheRequest(): void
    {
        $collector = $this->collectRoute(self::routeRequest('video', RelaxingController::class.'::addSource'));

        $this->assertSame([
            [
                'id' => 'csp.routes',
                'level' => 'info',
                'message' => 'The route "video" ('.RelaxingController::class.'::addSource()) relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.',
                'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
            ],
        ], array_values(array_filter($collector->getFindings(), static function (array $finding): bool {
            return 'csp.routes' === $finding['id'];
        })));
    }

    public function testTheFindingsOfTheRouteAreSortedWithTheOthers(): void
    {
        $collector = $this->collectRoute(self::routeRequest('invalid', RelaxingController::class.'::invalid'));

        $findings = $collector->getFindings();
        $this->assertSame(['error', 'csp.routes'], [$findings[0]['level'], $findings[0]['id']]);
        $this->assertSame(1, $collector->getFindingCounts()['error']);
    }

    /**
     * @dataProvider provideRequestsWithoutRouteReview
     */
    public function testOnlyTheRouteOfTheMainRequestIsReviewed(bool $subRequest, bool $routeName): void
    {
        $request = self::routeRequest($routeName ? 'video' : null, RelaxingController::class.'::addSource');
        $requestStack = new RequestStack();
        if ($subRequest) {
            $requestStack->push(Request::create('/'));
        }
        $requestStack->push($request);

        $collector = $this->collectRoute($request, $requestStack);

        $this->assertNotContains('csp.routes', array_column($collector->getFindings(), 'id'));
    }

    /**
     * @return iterable<string, array{bool, bool}>
     */
    public static function provideRequestsWithoutRouteReview(): iterable
    {
        yield 'a sub-request' => [true, true];
        yield 'a request without route' => [false, false];
    }

    public function testTheRouteIsNotReviewedWhereTheAttributesDoNotApply(): void
    {
        $collector = $this->collectRoute(self::routeRequest('video', RelaxingController::class.'::addSource'), null, new RouteChecker(false));

        $this->assertNotContains('csp.routes', array_column($collector->getFindings(), 'id'));
    }

    public function testItFindsTheRejectedSignedCookies(): void
    {
        // The listener removed "session.id" (seen by PHP as "session_id") and "remember_me" from the request
        $request = Request::create('/', 'GET', [], ['kept' => 'value', 'unsigned' => 'value'], [], [
            'HTTP_COOKIE' => 'session.id=forged; remember_me=forged; remember_me=again; kept=value; unsigned=value; broken',
        ]);

        $collector = $this->collect($request, new Response(), self::settings(['signed_cookie' => true], null, ['session_id', 'remember_me', 'kept']));

        $this->assertSame(['session_id', 'remember_me', 'kept'], $collector->getSignedCookieNames());
        $this->assertSame(['session_id', 'remember_me'], $collector->getRejectedCookies());
    }

    public function testEveryCookieIsSignedWithTheWildcard(): void
    {
        $request = Request::create('/', 'GET', [], ['kept' => 'value'], [], ['HTTP_COOKIE' => 'kept=value; dropped=value']);
        $response = new Response();

        $collector = new NelmioSecurityDataCollector(self::settings(['signed_cookie' => true], null, ['*']), []);
        $collector->collect($request, $response);
        $response->headers->setCookie(Cookie::create('first', 'value'));
        $response->headers->setCookie(Cookie::create('second', 'value', 0, '/admin'));
        $response->headers->setCookie(Cookie::create('second', 'value', 0, '/'));
        $collector->lateCollect();

        $this->assertSame(['dropped'], $collector->getRejectedCookies());
        $this->assertSame(['first', 'second'], $collector->getIssuedCookies());
    }

    public function testTheIssuedCookiesAreReadOnceTheListenersSignedThem(): void
    {
        $response = new Response();
        $response->headers->setCookie(Cookie::create('early', 'value'));

        $collector = new NelmioSecurityDataCollector(self::settings(['signed_cookie' => true], null, ['early', 'session']), []);
        $collector->collect(Request::create('/'), $response);

        // The session listener sets its cookie after the profiler collected the response
        $response->headers->setCookie(Cookie::create('session', 'value'));
        $response->headers->setCookie(Cookie::create('unsigned', 'value'));
        $this->assertSame([], $collector->getIssuedCookies());

        $collector->lateCollect();

        $this->assertSame(['early', 'session'], $collector->getIssuedCookies());
        $this->assertSame([], $collector->getRejectedCookies());
    }

    public function testItGradesTheResponse(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'no-referrer');

        $collector = $this->collect(Request::create('http://example.com/'), $response, self::settings(['csp' => true, 'forced_ssl.hsts_max_age' => true]));
        $analysis = $collector->getAnalysis();

        $this->assertSame('B', $analysis['grade']);
        $this->assertSame(
            ['Strict-Transport-Security' => 'https_only', 'Content-Security-Policy' => 'present', 'X-Frame-Options' => 'present', 'X-Content-Type-Options' => 'present', 'Referrer-Policy' => 'present', 'Permissions-Policy' => 'missing'],
            array_column($analysis['headers'], 'state', 'name')
        );
        $this->assertContains(['name' => 'Referrer-Policy', 'value' => 'no-referrer'], $collector->getRawHeaders());
        $this->assertSame('not_sent', $collector->getHeaderState('strict-transport-security')['state'] ?? null);
        $this->assertNull($collector->getHeaderState('Server'));
    }

    public function testTheGradeReadsTheCookiesOnceTheListenersSetThem(): void
    {
        $response = new Response();
        $collector = new NelmioSecurityDataCollector(self::settings(), []);
        $collector->collect(Request::create('https://example.com/'), $response);
        $this->assertSame([], $collector->getCookies());
        $this->assertSame([], self::cookieWarnings($collector));

        $response->headers->setCookie(Cookie::create('session', 'value', 0, '/', null, false, true, false, null));
        $response->headers->clearCookie('old');
        $collector->lateCollect();

        $this->assertSame([
            ['name' => 'session', 'secure' => false, 'http_only' => true, 'same_site' => null, 'cleared' => false],
            ['name' => 'old', 'secure' => false, 'http_only' => true, 'same_site' => null, 'cleared' => true],
        ], $collector->getCookies());
        $this->assertSame(['warning Set-Cookie: session', 'info Set-Cookie: session'], self::cookieWarnings($collector));
    }

    public function testRedirectsAreNotGraded(): void
    {
        $collector = $this->collect(Request::create('/'), new RedirectResponse('/elsewhere'));

        $this->assertNull($collector->getAnalysis()['grade']);
    }

    public function testItKeepsOnlyTheDataWhenSerialized(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'");

        $collector = new NelmioSecurityDataCollector(self::settings(['csp' => true]), []);
        $collector->collect(Request::create('/'), $response);
        $collector->lateCollect();

        $copy = unserialize(serialize($collector));
        $this->assertInstanceOf(NelmioSecurityDataCollector::class, $copy);
        $this->assertSame('enforced', $copy->getCspMode());
        $this->assertSame($collector->getHeaders(), $copy->getHeaders());
        $this->assertSame($collector->getAnalysis(), $copy->getAnalysis());
    }

    public function testReset(): void
    {
        $response = new Response();
        $response->headers->set('Content-Security-Policy', "default-src 'self'");
        $collector = $this->collect(Request::create('/'), $response);

        $collector->reset();

        $this->assertSame('none', $collector->getCspMode());
        $this->assertSame([], $collector->getHeaders());
        $this->assertSame([], $collector->getRawHeaders());
        $this->assertSame([], $collector->getFindings());
        $this->assertNull($collector->getReports());
    }

    public function testItReadsTheViolationReports(): void
    {
        $request = Request::create('/csp/report', 'POST', [], [], [], ['CONTENT_TYPE' => Report::REPORTING_API_CONTENT_TYPE], (string) json_encode([
            ['type' => 'csp-violation', 'body' => [
                'documentURL' => 'https://example.com/page',
                'blockedURL' => 'https://evil.example.org/x.js',
                'effectiveDirective' => 'script-src-elem',
                'disposition' => 'enforce',
                'sourceFile' => 'https://example.com/app.js',
                'lineNumber' => 3,
                'columnNumber' => 14,
                'sample' => 'alert(1)',
            ]],
            ['type' => 'csp-violation', 'body' => [
                'documentURL' => 'https://example.com/page',
                'blockedURL' => 'chrome-extension://abc',
                'effectiveDirective' => 'img-src',
            ]],
        ]));
        $request->attributes->set('_controller', 'nelmio_security.csp_reporter_controller::indexAction');

        $filter = new Filter();
        $filter->addNoiseDetector(new class implements NoiseDetectorInterface {
            public function match(Report $report, Request $request): bool
            {
                return 'chrome-extension://abc' === $report->getUri();
            }
        });

        $collector = $this->collect($request, new Response('', 204), null, $filter);

        $this->assertSame([
            'error' => null,
            'items' => [
                [
                    'directive' => 'script-src-elem',
                    'blocked_uri' => 'https://evil.example.org/x.js',
                    'document_uri' => 'https://example.com/page',
                    'source_file' => 'https://example.com/app.js',
                    'line' => 3,
                    'column' => 14,
                    'sample' => 'alert(1)',
                    'disposition' => 'enforce',
                    'dismissed' => false,
                ],
                [
                    'directive' => 'img-src',
                    'blocked_uri' => 'chrome-extension://abc',
                    'document_uri' => 'https://example.com/page',
                    'source_file' => null,
                    'line' => null,
                    'column' => null,
                    'sample' => null,
                    'disposition' => null,
                    'dismissed' => true,
                ],
            ],
        ], $collector->getReports());
    }

    public function testThePanelOnlyShowsTheKnownFieldsOfAReport(): void
    {
        $request = Request::create('/csp/report', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/csp-report'], (string) json_encode(['csp-report' => [
            'blocked-uri' => 'https://evil.example.org/x.js',
            'effective-directive' => 'script-src-elem',
            'line-number' => '12',
            'column-number' => ['a' => 1],
            'script-sample' => str_repeat('a', Report::MAX_VALUE_LENGTH + 10),
            'vendor-extension' => ['a' => [1, 2, 3]],
        ]]));
        $request->attributes->set('_controller', 'nelmio_security.csp_reporter_controller::indexAction');

        $this->assertSame([
            'error' => null,
            'items' => [
                [
                    'directive' => 'script-src-elem',
                    'blocked_uri' => 'https://evil.example.org/x.js',
                    'document_uri' => null,
                    'source_file' => null,
                    'line' => 12,
                    'column' => null,
                    'sample' => str_repeat('a', Report::MAX_VALUE_LENGTH),
                    'disposition' => null,
                    'dismissed' => false,
                ],
            ],
        ], $this->collect($request, new Response('', 204))->getReports());
    }

    public function testAnUnreadableReport(): void
    {
        $request = Request::create('/csp/report', 'POST');
        $request->attributes->set('_controller', 'nelmio_security.csp_reporter_controller::indexAction');

        $this->assertSame(
            ['error' => 'Content-Security-Policy Endpoint called without data', 'items' => []],
            $this->collect($request, new Response('', 411))->getReports()
        );
    }

    public function testOtherControllersCarryNoReport(): void
    {
        $request = Request::create('/', 'POST', [], [], [], [], '{"csp-report": {"blocked-uri": "https://example.com"}}');
        $request->attributes->set('_controller', 'App\Controller\HomeController');

        $this->assertNull($this->collect($request, new Response())->getReports());
    }

    public function testItReviewsTheConfiguration(): void
    {
        $parameters = new ParameterBag(['session.storage.options' => ['cookie_secure' => false]]);

        $collector = new NelmioSecurityDataCollector(self::settings(), ['csp' => ['enabled' => false]], $parameters);
        $collector->collect(Request::create('/'), new Response());

        $ids = array_column($collector->getFindings(), 'id');
        $this->assertContains('csp.missing', $ids);
        $this->assertContains('session_cookie.secure', $ids);

        $counts = $collector->getFindingCounts();
        $this->assertSame(['error', 'warning', 'info'], array_keys($counts));
        $this->assertSame(\count($ids), array_sum($counts));
    }

    /**
     * @param array<string, bool>                                                                        $features
     * @param array{hosts: list<string>, content_types: list<string>, request_matcher: string|null}|null $csp
     * @param list<string>                                                                               $signedCookies
     *
     * @return array{features: array<string, bool>, csp: array{hosts: list<string>, content_types: list<string>, request_matcher: string|null}, signed_cookies: list<string>}
     */
    private static function settings(array $features = [], ?array $csp = null, array $signedCookies = []): array
    {
        return [
            'features' => $features,
            'csp' => $csp ?? ['hosts' => [], 'content_types' => [], 'request_matcher' => null],
            'signed_cookies' => $signedCookies,
        ];
    }

    /**
     * @return list<string> the cookie warnings, as "level header"
     */
    private static function cookieWarnings(NelmioSecurityDataCollector $collector): array
    {
        $warnings = [];
        foreach ($collector->getAnalysis()['warnings'] as $warning) {
            if (0 === strpos($warning['header'], 'Set-Cookie')) {
                $warnings[] = $warning['level'].' '.$warning['header'];
            }
        }

        return $warnings;
    }

    /**
     * @param array{features: array<string, bool>, csp: array{hosts: list<string>, content_types: list<string>, request_matcher: string|null}, signed_cookies: list<string>}|null $settings
     */
    private function collect(Request $request, Response $response, ?array $settings = null, ?Filter $filter = null, ?DumpDataCollector $dumpDataCollector = null): NelmioSecurityDataCollector
    {
        $collector = new NelmioSecurityDataCollector($settings ?? self::settings(), [], null, $filter, null, $dumpDataCollector);
        $collector->collect($request, $response);
        $collector->lateCollect();

        return $collector;
    }

    private static function routeRequest(?string $route, string $controller): Request
    {
        $request = Request::create('/');
        $request->attributes->set('_controller', $controller);
        if (null !== $route) {
            $request->attributes->set('_route', $route);
        }

        return $request;
    }

    /**
     * Collects a request with a configuration whose policy the RelaxingController fixture relaxes.
     */
    private function collectRoute(Request $request, ?RequestStack $requestStack = null, ?RouteChecker $routeChecker = null): NelmioSecurityDataCollector
    {
        $config = (new Processor())->processConfiguration(new Configuration(), [[
            'csp' => ['enforce' => ['default-src' => ['self'], 'frame-src' => ['https://www.youtube.com']]],
        ]]);

        $collector = new NelmioSecurityDataCollector(self::settings(['csp' => true]), $config, null, null, $requestStack, null, $routeChecker ?? new RouteChecker(true));
        $collector->collect($request, new Response());
        $collector->lateCollect();

        return $collector;
    }
}
