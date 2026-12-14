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

use Nelmio\SecurityBundle\EventListener\ClickjackingListener;
use Nelmio\SecurityBundle\EventListener\PermissionsPolicyListener;
use Nelmio\SecurityBundle\EventListener\ReferrerPolicyListener;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Nelmio\SecurityBundle\SecurityHeaders;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

/**
 * The changes made to the Permissions-Policy, X-Frame-Options and Referrer-Policy headers of a
 * response, through the SecurityHeaders service.
 */
final class ResponseHeaderChangesTest extends ListenerTestCase
{
    public function testAChangeReplacesTheReferrerPolicy(): void
    {
        [$response, $changes] = $this->handle([new ReferrerPolicyListener(['no-referrer', 'strict-origin-when-cross-origin']), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setReferrerPolicy(['same-origin', 'strict-origin']);
        });

        $this->assertSame('same-origin, strict-origin', $response->headers->get('Referrer-Policy'));
        $this->assertSame(HeaderChange::APPLIED, $changes->all()[0]->getOutcome());
    }

    public function testTheLastReferrerPolicyWins(): void
    {
        [$response, $changes] = $this->handle([new ReferrerPolicyListener(['strict-origin-when-cross-origin']), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setReferrerPolicy('same-origin');
            $headers->setReferrerPolicy('no-referrer');
        });

        $this->assertSame('no-referrer', $response->headers->get('Referrer-Policy'));
        $this->assertStringStartsWith('Replaced by the change made by SecurityHeaders::setReferrerPolicy() in '.__FILE__.':', (string) $changes->all()[0]->getOutcome());
        $this->assertSame(HeaderChange::APPLIED, $changes->all()[1]->getOutcome());
    }

    public function testAChangeReplacesTheAllowlistOfItsFeatureOnly(): void
    {
        [$response, $changes] = $this->handle([new PermissionsPolicyListener(['camera' => [], 'microphone' => ['self'], 'fullscreen' => 'default']), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setPermission('camera', ['self', 'https://meet.example.org']);
            $headers->setPermission('display_capture', 'self');
        });

        $this->assertSame('camera=(self "https://meet.example.org"), microphone=(self), fullscreen=(self), display-capture=(self)', $response->headers->get('Permissions-Policy'));
        $this->assertSame(HeaderChange::APPLIED, $changes->all()[0]->getOutcome());
        $this->assertSame(HeaderChange::APPLIED, $changes->all()[1]->getOutcome());
    }

    public function testTheLastAllowlistOfAFeatureWins(): void
    {
        [$response, $changes] = $this->handle([new PermissionsPolicyListener(['camera' => []]), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setPermission('camera', '*');
            $headers->setPermission('microphone', 'self');
            $headers->setPermission('camera', 'self');
        });

        $this->assertSame('camera=(self), microphone=(self)', $response->headers->get('Permissions-Policy'));
        $this->assertStringStartsWith('Replaced by the change made by ', (string) $changes->all()[0]->getOutcome());
    }

    public function testAChangeSendsThePermissionsPolicyOfAFeatureEnabledWithoutPolicies(): void
    {
        [$response] = $this->handle([new PermissionsPolicyListener([]), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setPermission('camera', 'self');
        });

        $this->assertSame('camera=(self)', $response->headers->get('Permissions-Policy'));
    }

    /**
     * @param array<string, array<string, string>> $paths
     */
    #[DataProvider('provideFrameOptions')]
    public function testAChangeReplacesTheRuleOfThePath(array $paths, string $value, ?string $expected): void
    {
        [$response, $changes] = $this->handle([new ClickjackingListener($paths), 'onKernelResponse'], static function (SecurityHeaders $headers) use ($value): void {
            $headers->setFrameOptions($value);
        });

        $this->assertSame($expected, $response->headers->get('X-Frame-Options'));
        $this->assertSame(HeaderChange::APPLIED, $changes->all()[0]->getOutcome());
    }

    public static function provideFrameOptions(): iterable
    {
        yield 'SAMEORIGIN instead of DENY' => [['^/.*' => ['header' => 'DENY']], 'SAMEORIGIN', 'SAMEORIGIN'];
        yield 'ALLOW removes the header' => [['^/.*' => ['header' => 'DENY']], 'ALLOW', null];
        yield 'DENY instead of ALLOW' => [['^/.*' => ['header' => 'ALLOW']], 'DENY', 'DENY'];
        yield 'DENY where no rule applies' => [['^/admin' => ['header' => 'DENY']], 'deny', 'DENY'];
    }

    public function testTheLastFrameOptionsWin(): void
    {
        [$response] = $this->handle([new ClickjackingListener(['^/.*' => ['header' => 'DENY']]), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setFrameOptions('ALLOW');
            $headers->setFrameOptions('SAMEORIGIN');
        });

        $this->assertSame('SAMEORIGIN', $response->headers->get('X-Frame-Options'));
    }

    /**
     * @param callable(ResponseEvent): void   $listener
     * @param callable(SecurityHeaders): void $makeChange
     */
    #[DataProvider('provideHeadersSetByTheApplication')]
    public function testAHeaderSetByTheApplicationIsLeftUntouched(callable $listener, string $header, callable $makeChange): void
    {
        $response = new Response();
        $response->headers->set($header, 'set by the application');

        [$response, $changes] = $this->handle($listener, $makeChange, $response);

        $this->assertSame('set by the application', $response->headers->get($header));
        $this->assertSame(\sprintf('The response already carries its own %s header, which is left untouched.', $header), $changes->all()[0]->getOutcome());
    }

    public static function provideHeadersSetByTheApplication(): iterable
    {
        yield 'Referrer-Policy' => [[new ReferrerPolicyListener(['no-referrer']), 'onKernelResponse'], 'Referrer-Policy', static function (SecurityHeaders $headers): void {
            $headers->setReferrerPolicy('same-origin');
        }];
        yield 'Permissions-Policy' => [[new PermissionsPolicyListener(['camera' => []]), 'onKernelResponse'], 'Permissions-Policy', static function (SecurityHeaders $headers): void {
            $headers->setPermission('camera', 'self');
        }];
        yield 'X-Frame-Options' => [[new ClickjackingListener(['^/.*' => ['header' => 'DENY']]), 'onKernelResponse'], 'X-Frame-Options', static function (SecurityHeaders $headers): void {
            $headers->setFrameOptions('ALLOW');
        }];
    }

    /**
     * @param list<string> $contentTypes
     * @param list<string> $hosts
     */
    #[DataProvider('provideResponsesWithoutFrameOptions')]
    public function testTheFrameOptionsOfAResponseLeftOutAreNotApplied(Response $response, array $contentTypes, array $hosts, string $reason): void
    {
        [$response, $changes] = $this->handle([new ClickjackingListener(['^/.*' => ['header' => 'DENY']], $contentTypes, $hosts), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setFrameOptions('SAMEORIGIN');
        }, $response);

        $this->assertFalse($response->headers->has('X-Frame-Options'));
        $this->assertSame($reason, $changes->all()[0]->getOutcome());
    }

    public static function provideResponsesWithoutFrameOptions(): iterable
    {
        yield 'redirect' => [new RedirectResponse('/elsewhere'), [], [], 'Not sent on redirects.'];
        yield 'another content type' => [new Response('{}', 200, ['Content-Type' => 'application/json']), ['text/html'], [], 'clickjacking.content_types leaves the response out.'];
        yield 'another host' => [new Response(), [], ['^www\.example\.org$'], 'clickjacking.hosts leaves the request out.'];
    }

    public function testAChangeOnlyConcernsItsHeader(): void
    {
        [$response, $changes] = $this->handle([new ReferrerPolicyListener(['no-referrer']), 'onKernelResponse'], static function (SecurityHeaders $headers): void {
            $headers->setFrameOptions('SAMEORIGIN');
        });

        $this->assertSame('no-referrer', $response->headers->get('Referrer-Policy'));
        $this->assertNull($changes->all()[0]->getOutcome());
    }

    /**
     * @param callable(ResponseEvent): void   $listener
     * @param callable(SecurityHeaders): void $makeChange
     */
    #[DataProvider('provideLateChanges')]
    public function testAChangeMadeOnceTheHeaderIsBuiltIsRefused(callable $listener, string $header, callable $makeChange): void
    {
        $request = Request::create('/');
        $requestStack = new RequestStack();
        $requestStack->push($request);

        $listener($this->createResponseEvent($request, true, new Response()));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf('The %s header of the response is already built', $header));

        $makeChange(new SecurityHeaders($requestStack));
    }

    public static function provideLateChanges(): iterable
    {
        yield 'Referrer-Policy' => [[new ReferrerPolicyListener(['no-referrer']), 'onKernelResponse'], 'Referrer-Policy', static function (SecurityHeaders $headers): void {
            $headers->setReferrerPolicy('same-origin');
        }];
        yield 'Permissions-Policy' => [[new PermissionsPolicyListener(['camera' => []]), 'onKernelResponse'], 'Permissions-Policy', static function (SecurityHeaders $headers): void {
            $headers->setPermission('camera', 'self');
        }];
        yield 'X-Frame-Options' => [[new ClickjackingListener(['^/.*' => ['header' => 'DENY']]), 'onKernelResponse'], 'X-Frame-Options', static function (SecurityHeaders $headers): void {
            $headers->setFrameOptions('ALLOW');
        }];
    }

    public function testTheResponseOfASubRequestLeavesTheChangesOpen(): void
    {
        $mainRequest = Request::create('/');
        $subRequest = Request::create('/_fragment');
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);
        $listener = new ReferrerPolicyListener(['no-referrer']);
        $headers = new SecurityHeaders($requestStack);

        $listener->onKernelResponse($this->createResponseEvent($subRequest, false, new Response()));
        $headers->setReferrerPolicy('same-origin');
        $requestStack->pop();

        $response = new Response();
        $listener->onKernelResponse($this->createResponseEvent($mainRequest, true, $response));

        $this->assertSame('same-origin', $response->headers->get('Referrer-Policy'));
    }

    /**
     * @param callable(ResponseEvent): void   $listener
     * @param callable(SecurityHeaders): void $makeChanges
     *
     * @return array{Response, HeaderChanges}
     */
    private function handle(callable $listener, callable $makeChanges, ?Response $response = null): array
    {
        $request = Request::create('http://localhost/');
        $requestStack = new RequestStack();
        $requestStack->push($request);

        $makeChanges(new SecurityHeaders($requestStack));

        $response = $response ?? new Response();
        $listener($this->createResponseEvent($request, true, $response));

        return [$response, HeaderChanges::of($request)];
    }
}
