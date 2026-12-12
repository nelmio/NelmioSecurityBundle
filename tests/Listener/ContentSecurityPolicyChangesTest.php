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

namespace Nelmio\SecurityBundle\Tests\Listener;

use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGeneratorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputerInterface;
use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
use Nelmio\SecurityBundle\SecurityHeaders;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DumpDataCollector;

/**
 * The changes made to the policy of a response, through the SecurityHeaders service.
 */
final class ContentSecurityPolicyChangesTest extends ListenerTestCase
{
    private const CONFIG = [
        'enforce' => [
            'level1_fallback' => false,
            'default-src' => ["'self'"],
            'frame-src' => ['https://www.youtube.com'],
            'script-src' => ["'self'", 'https://cdn.example.org'],
        ],
        'report' => [
            'level1_fallback' => false,
            'default-src' => ["'self'"],
        ],
    ];

    public function testAChangeAppliesToBothPolicies(): void
    {
        [$response, $changes] = $this->handle($this->createListener(), static function (SecurityHeaders $headers): void {
            $headers->addCspSource('frame-src', 'https://player.vimeo.com');
        });

        $this->assertSame("default-src 'self'; frame-src https://www.youtube.com https://player.vimeo.com; script-src 'self' https://cdn.example.org", $response->headers->get('Content-Security-Policy'));
        $this->assertSame("default-src 'self'; frame-src 'self' https://player.vimeo.com", $response->headers->get('Content-Security-Policy-Report-Only'));
        $this->assertSame([PolicyChange::ENFORCE => PolicyChange::APPLIED, PolicyChange::REPORT => PolicyChange::APPLIED], $changes->all()[0]->getOutcomes());
    }

    /**
     * @dataProvider providePolicies
     */
    public function testAChangeAppliesToTheGivenPolicyOnly(string $policy, string $changedHeader, string $otherHeader, string $otherValue): void
    {
        [$response] = $this->handle($this->createListener(), static function (SecurityHeaders $headers) use ($policy): void {
            $headers->setCspDirective('img-src', "'self' https://img.example.org", $policy);
        });

        $this->assertStringContainsString("img-src 'self' https://img.example.org", (string) $response->headers->get($changedHeader));
        $this->assertSame($otherValue, $response->headers->get($otherHeader));
    }

    public static function providePolicies(): iterable
    {
        yield 'enforce' => [PolicyChange::ENFORCE, 'Content-Security-Policy', 'Content-Security-Policy-Report-Only', "default-src 'self'"];
        yield 'report' => [PolicyChange::REPORT, 'Content-Security-Policy-Report-Only', 'Content-Security-Policy', "default-src 'self'; frame-src https://www.youtube.com; script-src 'self' https://cdn.example.org"];
    }

    public function testTheChangesAreAppliedInTheirOrder(): void
    {
        [$response] = $this->handle($this->createListener(), static function (SecurityHeaders $headers): void {
            $headers->addCspSource('script-src', 'https://more.example.org', 'enforce');
            $headers->setCspDirective('script-src', "'self' https://scripts.example.org", 'enforce');
            $headers->addCspSource('script-src', 'https://other.example.org', 'enforce');
        });

        $this->assertSame("default-src 'self'; frame-src https://www.youtube.com; script-src 'self' https://scripts.example.org https://other.example.org", $response->headers->get('Content-Security-Policy'));
    }

    public function testTheConfiguredPolicyIsLeftUntouched(): void
    {
        // The builder of the configuration hands the same policy to every request
        $listener = $this->createListener();

        $this->handle($listener, static function (SecurityHeaders $headers): void {
            $headers->addCspSource('frame-src', 'https://player.vimeo.com');
            $headers->setCspDirective('upgrade-insecure-requests', true);
        });
        [$response] = $this->handle($listener, static function (): void {
        });

        $this->assertSame("default-src 'self'; frame-src https://www.youtube.com; script-src 'self' https://cdn.example.org", $response->headers->get('Content-Security-Policy'));
        $this->assertSame("default-src 'self'", $response->headers->get('Content-Security-Policy-Report-Only'));
    }

    public function testTheNoncesAreAddedToAChangedDirective(): void
    {
        $listener = $this->createListener();

        [$response] = $this->handle($listener, static function (SecurityHeaders $headers): void {
            $headers->setCspDirective('script-src', "'self' https://scripts.example.org", 'enforce');
            $headers->getCspNonce('script');
        });

        $this->assertSame("default-src 'self'; frame-src https://www.youtube.com; script-src 'self' https://scripts.example.org 'nonce-c2NyaXB0bm9uY2V2YWx1ZQ=='", $response->headers->get('Content-Security-Policy'));
    }

    public function testAnAdditionThatWouldRestrictTheDirectiveIsNotApplied(): void
    {
        [$response, $changes] = $this->handle($this->createListener(), static function (SecurityHeaders $headers): void {
            $headers->addCspSource('form-action', 'https://payments.example.org');
        });

        $this->assertStringNotContainsString('form-action', (string) $response->headers->get('Content-Security-Policy'));
        $this->assertSame(
            'Neither "form-action" nor a directive it falls back to is set: the browser already allows any source, and adding one would restrict it.',
            $changes->all()[0]->getOutcomes()[PolicyChange::ENFORCE]
        );
    }

    public function testAChangeDoesNotCreateAPolicy(): void
    {
        $config = self::CONFIG;
        unset($config['report']);

        [$response, $changes] = $this->handle($this->createListener($config), static function (SecurityHeaders $headers): void {
            $headers->setCspDirective('upgrade-insecure-requests', true);
        });

        $this->assertFalse($response->headers->has('Content-Security-Policy-Report-Only'));
        $this->assertSame([
            PolicyChange::ENFORCE => PolicyChange::APPLIED,
            PolicyChange::REPORT => 'The report-only policy has no directive, and a change does not create it.',
        ], $changes->all()[0]->getOutcomes());
    }

    /**
     * @dataProvider provideHeadersSetByTheApplication
     */
    public function testAPolicySetByTheApplicationIsLeftUntouched(string $header, string $enforceOutcome, string $reportOutcome): void
    {
        $response = new Response();
        $response->headers->set($header, "default-src 'none'");

        [$response, $changes] = $this->handle($this->createListener(), static function (SecurityHeaders $headers): void {
            $headers->addCspSource('img-src', 'https://img.example.org');
        }, $response);

        $this->assertSame("default-src 'none'", $response->headers->get($header));
        $this->assertSame([PolicyChange::ENFORCE => $enforceOutcome, PolicyChange::REPORT => $reportOutcome], $changes->all()[0]->getOutcomes());
    }

    public static function provideHeadersSetByTheApplication(): iterable
    {
        yield 'enforced' => ['Content-Security-Policy', 'The response already carries a Content-Security-Policy header, which is left untouched.', PolicyChange::APPLIED];
        yield 'report-only' => ['Content-Security-Policy-Report-Only', PolicyChange::APPLIED, 'The response already carries a Content-Security-Policy-Report-Only header, which is left untouched.'];
    }

    /**
     * @dataProvider provideResponsesWithoutPolicy
     *
     * @param list<string> $hosts
     */
    public function testTheChangesOfAResponseWithoutPolicyAreNotApplied(Response $response, array $hosts, ?bool $requestMatched, int $dumpsCount, string $reason): void
    {
        $requestMatcher = null;
        if (null !== $requestMatched) {
            $requestMatcher = $this->createStub(RequestMatcherInterface::class);
            $requestMatcher->method('matches')->willReturn($requestMatched);
        }
        $dumpDataCollector = $this->createStub(DumpDataCollector::class);
        $dumpDataCollector->method('getDumpsCount')->willReturn($dumpsCount);

        [$response, $changes] = $this->handle($this->createListener(self::CONFIG, $hosts, $requestMatcher, $dumpDataCollector), static function (SecurityHeaders $headers): void {
            $headers->addCspSource('img-src', 'https://img.example.org');
        }, $response);

        $this->assertFalse($response->headers->has('Content-Security-Policy'));
        $this->assertFalse($response->headers->has('Content-Security-Policy-Report-Only'));
        $this->assertSame([PolicyChange::ENFORCE => $reason, PolicyChange::REPORT => $reason], $changes->all()[0]->getOutcomes());
    }

    public static function provideResponsesWithoutPolicy(): iterable
    {
        yield 'redirect' => [new RedirectResponse('/elsewhere'), [], null, 0, 'Not sent on redirects.'];
        yield 'another host' => [new Response(), ['www.example.org'], null, 0, 'csp.hosts or csp.content_types leave the response out.'];
        yield 'request matcher' => [new Response(), [], false, 0, 'csp.request_matcher leaves the request out.'];
        yield 'dump' => [new Response(), [], null, 1, 'The response carries the output of dump(), and is sent without a policy.'];
    }

    public function testAChangeMadeOnceTheResponseIsHandledIsRefused(): void
    {
        $request = Request::create('/');
        $requestStack = new RequestStack();
        $requestStack->push($request);
        $listener = $this->createListener();
        $headers = new SecurityHeaders($requestStack, $listener);

        $listener->onKernelRequest($this->createRequestEvent($request, true));
        $listener->onKernelResponse($this->createResponseEvent($request, true, new Response()));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('The Content Security Policy of the response is already built');

        // As a template streamed after the response was sent would
        $headers->addCspSource('img-src', 'https://img.example.org');
    }

    public function testTheResponseOfASubRequestLeavesTheChangesOpen(): void
    {
        $mainRequest = Request::create('/');
        $subRequest = Request::create('/_fragment');
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $listener = $this->createListener();
        $headers = new SecurityHeaders($requestStack, $listener);

        $listener->onKernelRequest($this->createRequestEvent($mainRequest, true));
        $requestStack->push($subRequest);
        $headers->addCspSource('img-src', 'https://img.example.org');
        $listener->onKernelResponse($this->createResponseEvent($subRequest, false, new Response()));
        // The page goes on after the fragment
        $headers->addCspSource('frame-src', 'https://player.vimeo.com');
        $requestStack->pop();

        $response = new Response();
        $listener->onKernelResponse($this->createResponseEvent($mainRequest, true, $response));

        $this->assertSame("default-src 'self'; frame-src https://www.youtube.com https://player.vimeo.com; script-src 'self' https://cdn.example.org; img-src 'self' https://img.example.org", $response->headers->get('Content-Security-Policy'));
    }

    /**
     * @param callable(SecurityHeaders): void $makeChanges
     *
     * @return array{Response, PolicyChanges}
     */
    private function handle(ContentSecurityPolicyListener $listener, callable $makeChanges, ?Response $response = null): array
    {
        $request = Request::create('http://localhost/');
        $requestStack = new RequestStack();
        $requestStack->push($request);

        $listener->onKernelRequest($this->createRequestEvent($request, true));
        $makeChanges(new SecurityHeaders($requestStack, $listener));

        $response = $response ?? new Response();
        $listener->onKernelResponse($this->createResponseEvent($request, true, $response));

        return [$response, PolicyChanges::of($request)];
    }

    /**
     * @param array{enforce?: array<string, mixed>, report?: array<string, mixed>} $config
     * @param list<string>                                                         $hosts
     */
    private function createListener(array $config = self::CONFIG, array $hosts = [], ?RequestMatcherInterface $requestMatcher = null, ?DumpDataCollector $dumpDataCollector = null): ContentSecurityPolicyListener
    {
        $nonceGenerator = $this->createStub(NonceGeneratorInterface::class);
        $nonceGenerator->method('generate')->willReturn('c2NyaXB0bm9uY2V2YWx1ZQ==');

        return new ContentSecurityPolicyListener(
            ConfigurationDirectiveSetBuilder::create($config, 'report'),
            ConfigurationDirectiveSetBuilder::create($config, 'enforce'),
            $nonceGenerator,
            $this->createStub(ShaComputerInterface::class),
            false,
            $hosts,
            [],
            $requestMatcher,
            $dumpDataCollector,
            null,
            null,
            false
        );
    }
}
