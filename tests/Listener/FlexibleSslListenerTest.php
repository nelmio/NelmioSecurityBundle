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
use PHPUnit\Framework\MockObject\Stub;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Event\LogoutEvent;

class FlexibleSslListenerTest extends ListenerTestCase
{
    /**
     * @var Stub&HttpKernelInterface
     */
    private $kernel;

    /**
     * @var Stub&EventDispatcherInterface
     */
    private $dispatcher;
    private FlexibleSslListener $listener;

    protected function setUp(): void
    {
        $this->kernel = $this->createStub(HttpKernelInterface::class);
        $this->dispatcher = $this->createStub(EventDispatcherInterface::class);
        $this->listener = new FlexibleSslListener('auth', false, $this->dispatcher);
    }

    public function testKernelRequestWithNonAuthedNonSslRequest(): void
    {
        $request = Request::create('http://localhost/');

        $event = $this->createRequestEventWithKernel($this->kernel, $request, true);
        $this->listener->onKernelRequest($event);

        $this->assertFalse($event->hasResponse());
    }

    public function testKernelRequestWithAuthedNonSslRequest(): void
    {
        $request = Request::create('http://localhost/');
        $request->cookies->set('auth', '1');

        $event = $this->createRequestEventWithKernel($this->kernel, $request, true);
        $this->listener->onKernelRequest($event);

        $this->assertTrue($event->hasResponse());
        $this->assertTrue($event->getResponse()->isRedirection());
    }

    public function testKernelRequestWithNonAuthedSslRequest(): void
    {
        $request = Request::create('https://localhost/');

        $event = $this->createRequestEventWithKernel($this->kernel, $request, true);
        $this->listener->onKernelRequest($event);

        $this->assertFalse($event->hasResponse());
    }

    public function testKernelRequestWithAuthedSslRequest(): void
    {
        $request = Request::create('https://localhost/');
        $request->cookies->set('auth', '1');

        $event = $this->createRequestEventWithKernel($this->kernel, $request, true);
        $this->listener->onKernelRequest($event);

        $this->assertFalse($event->hasResponse());
    }

    /**
     * @runInSeparateProcess
     */
    public function testPostLoginKernelResponse(): void
    {
        session_id('0123456789abcdef');
        $request = Request::create('https://localhost/');

        $response = new Response();

        $event = $this->createResponseEventWithKernel($this->kernel, $request, true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY);
        $this->assertTrue(isset($cookies['']['/']['auth']));
        $this->assertSame('1', $cookies['']['/']['auth']->getValue());
        $this->assertFalse($cookies['']['/']['auth']->isSecure());

        $this->assertTrue(isset($cookies['']['/'][session_name()]));
        $this->assertSame(session_id(), $cookies['']['/'][session_name()]->getValue());
        $this->assertTrue($cookies['']['/'][session_name()]->isSecure());
    }

    /**
     * The auth cookie is only read by the server, which redirects to HTTPS: scripts have no use for it.
     */
    public function testPostLoginKernelResponseHidesTheAuthCookieFromScripts(): void
    {
        $response = new Response();
        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookie = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/']['auth'] ?? null;
        $this->assertInstanceOf(Cookie::class, $cookie);
        $this->assertSame('1', $cookie->getValue());
        $this->assertTrue($cookie->isHttpOnly());
        // it must still reach the pages served over HTTP, which redirect to HTTPS
        $this->assertFalse($cookie->isSecure());
        $this->assertSame(Cookie::SAMESITE_LAX, $cookie->getSameSite());
        $this->assertSame('/', $cookie->getPath());
        $this->assertNull($cookie->getDomain());
    }

    public function testPostLoginKernelResponseForceCookiesToBeSecure(): void
    {
        $request = Request::create('https://localhost/');

        $unsecureCookie = Cookie::create(
            'unsecure',
            'unsecure_value',
            100,
            '/',
            null,
            false
        );
        $response = new Response();
        $response->headers->setCookie($unsecureCookie);

        $event = $this->createResponseEventWithKernel($this->kernel, $request, true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY);
        $this->assertTrue(isset($cookies['']['/']['unsecure']));
        $this->assertSame('unsecure_value', $cookies['']['/']['unsecure']->getValue());
        $this->assertTrue($cookies['']['/']['unsecure']->isSecure());
    }

    public function testPostLoginKernelResponseKeepsAttributesOfCookiesForcedSecure(): void
    {
        $response = new Response();
        $response->headers->setCookie(Cookie::create('embedded', 'a b', 100, '/app', 'example.org', false, false, true, Cookie::SAMESITE_NONE));

        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookie = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['example.org']['/app']['embedded'];
        $this->assertTrue($cookie->isSecure());
        $this->assertSame('a b', $cookie->getValue());
        $this->assertSame(100, $cookie->getExpiresTime());
        $this->assertFalse($cookie->isHttpOnly());
        $this->assertTrue($cookie->isRaw());
        $this->assertSame(Cookie::SAMESITE_NONE, $cookie->getSameSite());
    }

    public function testPostLoginKernelResponseKeepsPartitionedCookiesPartitioned(): void
    {
        if (!(new \ReflectionClass(Cookie::class))->hasMethod('withPartitioned')) {
            $this->markTestSkipped('Requires symfony/http-foundation 6.4 or newer.');
        }

        $response = new Response();
        $response->headers->setCookie(Cookie::create('embedded', 'value', 0, '/', null, false, true, false, Cookie::SAMESITE_NONE)->withPartitioned());
        $response->headers->setCookie(Cookie::create('plain', 'value', 0, '/', null, false));

        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'];
        $this->assertTrue($cookies['embedded']->isSecure());
        $this->assertTrue($cookies['embedded']->isPartitioned());
        $this->assertTrue($cookies['plain']->isSecure());
        $this->assertFalse($cookies['plain']->isPartitioned());
    }

    /**
     * @dataProvider provideSessionSameSite
     *
     * @runInSeparateProcess
     */
    public function testPostLoginKernelResponseKeepsTheSameSiteOfTheSessionCookie(string $configured, string $expected): void
    {
        $this->assertNotFalse(ini_set('session.cookie_samesite', $configured));
        session_id('0123456789abcdef');

        $response = new Response();
        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $sessionName = session_name();
        $this->assertIsString($sessionName);
        $cookie = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'][$sessionName];
        $this->assertSame($expected, $cookie->getSameSite());
        $this->assertTrue($cookie->isSecure());
    }

    public static function provideSessionSameSite(): array
    {
        return [
            'Strict is not downgraded' => ['Strict', Cookie::SAMESITE_STRICT],
            'None is kept' => ['None', Cookie::SAMESITE_NONE],
            'Lax is kept' => ['Lax', Cookie::SAMESITE_LAX],
            'Lax when not configured' => ['', Cookie::SAMESITE_LAX],
        ];
    }

    /**
     * @runInSeparateProcess
     */
    public function testPostLoginKernelResponseDoesNotSendASessionCookieWithoutSession(): void
    {
        $this->assertSame('', session_id());

        $response = new Response();
        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $sessionName = session_name();
        $this->assertIsString($sessionName);
        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'];
        $this->assertArrayNotHasKey($sessionName, $cookies);
        $this->assertSame('1', $cookies['auth']->getValue());
    }

    /**
     * @runInSeparateProcess
     */
    public function testPostLoginKernelResponseKeepsTheLifetimeOfTheSessionCookie(): void
    {
        $this->assertNotFalse(ini_set('session.cookie_lifetime', '3600'));
        session_id('0123456789abcdef');

        $before = time();
        $response = new Response();
        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $sessionName = session_name();
        $this->assertIsString($sessionName);
        $cookie = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'][$sessionName];
        $this->assertSame('0123456789abcdef', $cookie->getValue());
        $this->assertGreaterThanOrEqual($before + 3600, $cookie->getExpiresTime());
        $this->assertLessThanOrEqual(time() + 3600, $cookie->getExpiresTime());
        $this->assertTrue($cookie->isSecure());
    }

    /**
     * @runInSeparateProcess
     */
    public function testPostLoginKernelResponseKeepsASessionCookieWithoutLifetimeUntilTheBrowserCloses(): void
    {
        $this->assertNotFalse(ini_set('session.cookie_lifetime', '0'));
        session_id('0123456789abcdef');

        $response = new Response();
        $event = $this->createResponseEventWithKernel($this->kernel, Request::create('https://localhost/'), true, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $sessionName = session_name();
        $this->assertIsString($sessionName);
        $cookie = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'][$sessionName];
        $this->assertSame('0123456789abcdef', $cookie->getValue());
        $this->assertSame(0, $cookie->getExpiresTime());
    }

    public function testKernelRequestSkipsSubReqs(): void
    {
        $request = Request::create('http://localhost/');
        $request->cookies->set('auth', '1');

        $event = $this->createRequestEventWithKernel($this->kernel, $request, false);
        $this->listener->onKernelRequest($event);

        $this->assertFalse($event->hasResponse());
    }

    public function testPostLoginKernelResponseSkipsSubReqs(): void
    {
        $request = Request::create('https://localhost/');

        $response = new Response();

        $event = $this->createResponseEventWithKernel($this->kernel, $request, false, $response);
        $this->listener->onPostLoginKernelResponse($event);

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY);
        $this->assertFalse(isset($cookies['']['/']['auth']));
    }

    public function testSecureLogout(): void
    {
        $response = new RedirectResponse('https://foo');
        $request = $this->getMockBuilder(Request::class)->getMock();
        $token = $this->getMockBuilder(TokenInterface::class)->getMock();

        $logoutEvent = new LogoutEvent($request, $token);
        $logoutEvent->setResponse($response);
        $this->listener->onLogout($logoutEvent);

        $this->assertSame('https://foo', $response->headers->get('Location'));
        $this->assertAuthCookieIsCleared($response);
    }

    public function testLogoutWithoutResponse(): void
    {
        $logoutEvent = new LogoutEvent($this->createStub(Request::class), $this->createStub(TokenInterface::class));

        $this->listener->onLogout($logoutEvent);

        $this->assertNull($logoutEvent->getResponse());
    }

    public function testUnsecuredLogout(): void
    {
        $unsecuredLogoutListener = new FlexibleSslListener('auth', true, $this->dispatcher);

        $response = new RedirectResponse('https://foo');
        $request = $this->getMockBuilder(Request::class)->getMock();
        $token = $this->getMockBuilder(TokenInterface::class)->getMock();

        $logoutEvent = new LogoutEvent($request, $token);
        $logoutEvent->setResponse($response);
        $unsecuredLogoutListener->onLogout($logoutEvent);

        $this->assertSame('http://foo', $response->headers->get('Location'));
        $this->assertAuthCookieIsCleared($response);
    }

    private function assertAuthCookieIsCleared(Response $response): void
    {
        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY);
        $this->assertTrue(isset($cookies['']['/']['auth']), 'The logout response clears the auth cookie.');
        $this->assertTrue($cookies['']['/']['auth']->isCleared());
    }
}
