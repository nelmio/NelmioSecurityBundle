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

use Nelmio\SecurityBundle\EventListener\FlexibleSslListener;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;

/**
 * The listener is a shared service: with a runtime that keeps the kernel between requests
 * (FrankenPHP worker mode, RoadRunner, Swoole), what a login registers must end with its request.
 */
class FlexibleSslLoginListenerTest extends ListenerTestCase
{
    private EventDispatcher $dispatcher;
    private FlexibleSslListener $listener;

    protected function setUp(): void
    {
        $this->dispatcher = new EventDispatcher();
        $this->listener = new FlexibleSslListener('auth', false, $this->dispatcher);
    }

    public function testResponseOfTheLoginRequestGetsTheAuthCookie(): void
    {
        $request = Request::create('https://example.org/login');
        $this->login($request);

        $response = $this->dispatchResponse($request);

        $this->assertSame(['auth'], $this->getCookieNames($response));
    }

    public function testLoginDoesNotAffectTheResponsesOfTheNextRequests(): void
    {
        $request = Request::create('https://example.org/login');
        $this->login($request);
        $this->dispatchResponse($request);

        // another visitor, served by the same worker
        $response = new Response();
        $response->headers->setCookie(Cookie::create('locale', 'fr'));
        $this->dispatchResponse(Request::create('http://example.org/'), true, $response);

        $this->assertSame(['locale'], $this->getCookieNames($response));
        $this->assertFalse($response->headers->getCookies()[0]->isSecure());
        $this->assertSame([], $this->dispatcher->getListeners(KernelEvents::RESPONSE));
    }

    public function testEachLoginGetsTheAuthCookie(): void
    {
        $firstRequest = Request::create('https://example.org/login');
        $this->login($firstRequest);
        $this->dispatchResponse($firstRequest);

        $secondRequest = Request::create('https://example.org/login');
        $this->login($secondRequest);
        $response = $this->dispatchResponse($secondRequest);

        $this->assertSame(['auth'], $this->getCookieNames($response));
        $this->assertSame([], $this->dispatcher->getListeners(KernelEvents::RESPONSE));
    }

    public function testTwoLoginsInARequestRegisterTheListenerOnce(): void
    {
        $request = Request::create('https://example.org/login');
        $this->login($request);
        $this->login($request);

        $this->assertCount(1, $this->dispatcher->getListeners(KernelEvents::RESPONSE));
    }

    public function testResponseOfASubRequestDoesNotEndTheLogin(): void
    {
        $request = Request::create('https://example.org/login');
        $this->login($request);

        $subResponse = $this->dispatchResponse(Request::create('https://example.org/_fragment'), false);
        $response = $this->dispatchResponse($request);

        $this->assertSame([], $this->getCookieNames($subResponse));
        $this->assertSame(['auth'], $this->getCookieNames($response));
    }

    /**
     * The response of a login may never reach the listener, when the worker serving it is stopped
     * for instance: the next request must not inherit that login.
     */
    public function testLoginWithoutResponseDoesNotAffectTheNextRequest(): void
    {
        $this->login(Request::create('https://example.org/login'));

        // another visitor, served by the same worker
        $request = Request::create('https://example.org/');
        $this->listener->onKernelRequest($this->createRequestEvent($request, true));
        $response = $this->dispatchResponse($request);

        $this->assertSame([], $this->getCookieNames($response));
        $this->assertSame([], $this->dispatcher->getListeners(KernelEvents::RESPONSE));
    }

    public function testLoginAfterALoginWithoutResponseGetsTheAuthCookie(): void
    {
        $this->login(Request::create('https://example.org/login'));

        $request = Request::create('https://example.org/login');
        $this->listener->onKernelRequest($this->createRequestEvent($request, true));
        $this->login($request);
        $response = $this->dispatchResponse($request);

        $this->assertSame(['auth'], $this->getCookieNames($response));
        $this->assertSame([], $this->dispatcher->getListeners(KernelEvents::RESPONSE));
    }

    public function testSubRequestDoesNotEndTheLogin(): void
    {
        $request = Request::create('https://example.org/login');
        $this->listener->onKernelRequest($this->createRequestEvent($request, true));
        $this->login($request);
        $this->listener->onKernelRequest($this->createRequestEvent(Request::create('https://example.org/_fragment'), false));

        $response = $this->dispatchResponse($request);

        $this->assertSame(['auth'], $this->getCookieNames($response));
    }

    private function login(Request $request): void
    {
        $this->listener->onLogin(new InteractiveLoginEvent($request, $this->createStub(TokenInterface::class)));
    }

    private function dispatchResponse(Request $request, bool $mainRequest = true, ?Response $response = null): Response
    {
        $response ??= new Response();
        $this->dispatcher->dispatch($this->createResponseEvent($request, $mainRequest, $response), KernelEvents::RESPONSE);

        return $response;
    }

    /**
     * @return array<int, string>
     */
    private function getCookieNames(Response $response): array
    {
        return array_map(static fn (Cookie $cookie): string => $cookie->getName(), $response->headers->getCookies());
    }
}
