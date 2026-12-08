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

use Nelmio\SecurityBundle\EventListener\ForcedSslListener;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class ForcedSslListenerTest extends ListenerTestCase
{
    #[DataProvider('provideHstsHeaders')]
    public function testHstsHeaders(int $hstsMaxAge, bool $hstsSubdomains, bool $hstsPreload, string $result): void
    {
        $listener = new ForcedSslListener($hstsMaxAge, $hstsSubdomains, $hstsPreload);

        $response = $this->callListenerResp($listener, 'https://localhost/', true);
        $this->assertSame($result, $response->headers->get('Strict-Transport-Security'));
    }

    #[DataProvider('provideHstsOptions')]
    public function testHstsHeadersNotSetForNonSecureRequest(int $hstsMaxAge, bool $hstsSubdomains, bool $hstsPreload): void
    {
        $listener = new ForcedSslListener($hstsMaxAge, $hstsSubdomains, $hstsPreload);

        $response = $this->callListenerResp($listener, 'http://localhost/', true);
        $this->assertNull($response->headers->get('Strict-Transport-Security'));
    }

    /**
     * @return list<array{int, bool, bool, string}>
     */
    public static function provideHstsHeaders(): array
    {
        return [
            [60, true, false, 'max-age=60; includeSubDomains'],
            [60, false, false, 'max-age=60'],
            [3600, true, false, 'max-age=3600; includeSubDomains'],
            [3600, false, false, 'max-age=3600'],
            [3600, true, true, 'max-age=3600; includeSubDomains; preload'],
            [3600, false, true, 'max-age=3600; preload'],
        ];
    }

    /**
     * @return iterable<array{int, bool, bool}>
     */
    public static function provideHstsOptions(): iterable
    {
        foreach (self::provideHstsHeaders() as [$hstsMaxAge, $hstsSubdomains, $hstsPreload]) {
            yield [$hstsMaxAge, $hstsSubdomains, $hstsPreload];
        }
    }

    public function testForcedSslSkipsSubReqs(): void
    {
        $listener = new ForcedSslListener(60, true);

        $response = $this->callListenerReq($listener, 'https://localhost/', false);
        $this->assertNull($response);

        $response = $this->callListenerResp($listener, 'https://localhost/', false);
        $this->assertNull($response->headers->get('Strict-Transport-Security'));
    }

    public function testASubRequestOverHttpIsNotRedirected(): void
    {
        $listener = new ForcedSslListener(60, true);

        $this->assertNull($this->callListenerReq($listener, 'http://localhost/', false));
    }

    #[DataProvider('provideMethods')]
    public function testOnlySafeMethodsAreRedirected(string $method, bool $redirected): void
    {
        $listener = new ForcedSslListener(60, true);

        $event = $this->createRequestEvent(Request::create('http://localhost/form', $method), true);
        $listener->onKernelRequest($event);

        $this->assertSame($redirected, $event->hasResponse());
    }

    public static function provideMethods(): iterable
    {
        yield 'GET' => ['GET', true];
        yield 'HEAD' => ['HEAD', true];
        yield 'POST' => ['POST', false];
        yield 'DELETE' => ['DELETE', false];
    }

    public function testHstsIsNotPreloadedByDefault(): void
    {
        $listener = new ForcedSslListener(31536000, true);

        $response = $this->callListenerResp($listener, 'https://localhost/', true);
        $this->assertSame('max-age=31536000; includeSubDomains', $response->headers->get('Strict-Transport-Security'));
    }

    public function testForcedSslSkipsAllowedURLs(): void
    {
        $listener = new ForcedSslListener(60, true, false, ['^/foo/', 'bar']);

        $response = $this->callListenerReq($listener, 'http://localhost/foo/lala', true);
        $this->assertNull($response);

        $response = $this->callListenerReq($listener, 'http://localhost/lala/foo/lala', true);
        $this->assertInstanceOf(Response::class, $response);
        $this->assertSame('https://localhost/lala/foo/lala', $response->headers->get('Location'));

        $response = $this->callListenerReq($listener, 'https://localhost/lala/abarb', true);
        $this->assertNull($response);
    }

    public function testForcedSslOnlyUsesHosts(): void
    {
        $listener = new ForcedSslListener(60, true, false, [], ['^foo\.com$', '\.example\.org$']);

        $response = $this->callListenerReq($listener, 'http://afoo.com/foo/lala', true);
        $this->assertNull($response);

        $response = $this->callListenerReq($listener, 'http://foo.com/foo/lala', true);
        $this->assertInstanceOf(Response::class, $response);
        $this->assertSame('https://foo.com/foo/lala', $response->headers->get('Location'));

        $response = $this->callListenerReq($listener, 'http://test.example.org/foo/lala', true);
        $this->assertInstanceOf(Response::class, $response);
        $this->assertSame('https://test.example.org/foo/lala', $response->headers->get('Location'));
    }

    public function testForcedSslRedirectStatusCodes(): void
    {
        $listener = new ForcedSslListener(null, false);

        $response = $this->callListenerReq($listener, '/foo/lala', true);
        $this->assertInstanceOf(Response::class, $response);
        $this->assertSame(302, $response->getStatusCode());

        $listener = new ForcedSslListener(null, false, false, [], [], 301);

        $response = $this->callListenerReq($listener, '/foo/lala', true);
        $this->assertInstanceOf(Response::class, $response);
        $this->assertSame(301, $response->getStatusCode());
    }

    private function callListenerReq(ForcedSslListener $listener, string $uri, bool $mainReq): ?Response
    {
        $request = Request::create($uri);

        $event = $this->createRequestEvent($request, $mainReq);
        $listener->onKernelRequest($event);

        return $event->getResponse();
    }

    private function callListenerResp(ForcedSslListener $listener, string $uri, bool $mainReq): Response
    {
        $request = Request::create($uri);
        $response = new Response();

        $event = $this->createResponseEvent($request, $mainReq, $response);
        $listener->onKernelResponse($event);

        return $response;
    }
}
