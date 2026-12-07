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

use Nelmio\SecurityBundle\EventListener\SignedCookieListener;
use Nelmio\SecurityBundle\Signer;
use Nelmio\SecurityBundle\Signer\SignerInterface;
use PHPUnit\Framework\MockObject\Stub;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;
use Symfony\Component\HttpKernel\HttpKernelInterface;

class SignedCookieListenerTest extends ListenerTestCase
{
    private Signer $signer;

    /**
     * @var Stub&HttpKernelInterface
     */
    private $kernel;

    protected function setUp(): void
    {
        // the cookies read in these tests were signed in the format used before key derivation
        $this->signer = new Signer('secret', 'sha1', 'md5', '.', true);
        $this->kernel = $this->createStub(HttpKernelInterface::class);
    }

    /**
     * @dataProvider provideCookieReading
     *
     * @param list<string>          $signedCookieNames
     * @param array<string, string> $inputCookies
     * @param array<string, string> $expectedCookies
     */
    public function testCookieReading(array $signedCookieNames, array $inputCookies, array $expectedCookies): void
    {
        $listener = new SignedCookieListener($this->signer, $signedCookieNames);
        $request = Request::create('/', 'GET', [], $inputCookies);

        $event = $this->createRequestEventWithKernel($this->kernel, $request, true);
        $listener->onKernelRequest($event);

        $this->assertSame($expectedCookies, $request->cookies->all());
    }

    public static function provideCookieReading(): array
    {
        return [
            [[], [], []],
            [[], ['foo' => 'bar'], ['foo' => 'bar']],
            [['foo'], ['foo' => 'bar'], []],
            [['foo'], ['foo' => 'bar.ca3756f81d3728a023bdc8a622c0906f373b795e'], ['foo' => 'bar']],
            [['*'], ['foo' => 'bar.ca3756f81d3728a023bdc8a622c0906f373b795e'], ['foo' => 'bar']],
            [['*'], ['foo' => 'bar.ca3756f81d3728a023bdc8a622c0906f373b795d'], []],
            [['*'], ['foo' => '.25af6174a0fcecc4d346680a72b7ce644b9a88e8'], ['foo' => '']],
            [['*'], ['legacy' => 'bar.d42bb85e6f20b90034d986ad68501a2d'], ['legacy' => 'bar']],
            [['*'], ['legacy' => 'bar.d42bb85e6f20b90034d986ad68501a2a'], []],
        ];
    }

    /**
     * @dataProvider provideCookieWriting
     *
     * @param list<string>          $signedCookieNames
     * @param array<string, string> $inputCookies
     * @param array<string, string> $expectedCookies
     */
    public function testCookieWriting(array $signedCookieNames, array $inputCookies, array $expectedCookies): void
    {
        $listener = new SignedCookieListener($this->signer, $signedCookieNames);
        $request = Request::create('/');

        $response = new Response();
        foreach ($inputCookies as $name => $cookie) {
            $response->headers->setCookie(Cookie::create($name, $cookie));
        }

        $event = $this->createResponseEventWithKernel($this->kernel, $request, true, $response);
        $listener->onKernelResponse($event);

        $responseCookieValues = [];
        foreach ($response->headers->getCookies() as $cookie) {
            $responseCookieValues[$cookie->getName()] = $cookie->getValue();
        }

        $this->assertSame($expectedCookies, $responseCookieValues);
    }

    public static function provideCookieWriting(): array
    {
        return [
            [[], [], []],
            [[], ['foo' => 'bar'], ['foo' => 'bar']],
            [['foo'], ['foo' => 'bar'], ['foo' => 'bar.5eda3d2fba3636e58fca33c974bd784a39547612']],
            [['*'], ['foo' => 'bar'], ['foo' => 'bar.5eda3d2fba3636e58fca33c974bd784a39547612']],
            [['*'], ['foo' => null], ['foo' => '.f864de0d8cd3b21411ea16a248f94e19fc8cf163']],
        ];
    }

    public function testCookieWritingKeepsTheCookieAttributes(): void
    {
        $listener = new SignedCookieListener(new Signer('secret', 'sha256'), ['*']);
        $response = new Response();
        $response->headers->setCookie(Cookie::create('foo', 'a b', 100, '/app', 'example.org', true, false, true, Cookie::SAMESITE_NONE));

        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $cookies = $response->headers->getCookies();
        $this->assertCount(1, $cookies);
        $this->assertStringStartsWith('a b.', (string) $cookies[0]->getValue());
        $this->assertSame(100, $cookies[0]->getExpiresTime());
        $this->assertSame('/app', $cookies[0]->getPath());
        $this->assertSame('example.org', $cookies[0]->getDomain());
        $this->assertTrue($cookies[0]->isSecure());
        $this->assertFalse($cookies[0]->isHttpOnly());
        $this->assertTrue($cookies[0]->isRaw());
        $this->assertSame(Cookie::SAMESITE_NONE, $cookies[0]->getSameSite());
    }

    public function testCookieWritingKeepsPartitionedCookiesPartitioned(): void
    {
        if (!(new \ReflectionClass(Cookie::class))->hasMethod('withPartitioned')) {
            $this->markTestSkipped('Requires symfony/http-foundation 6.4 or newer.');
        }

        $listener = new SignedCookieListener(new Signer('secret', 'sha256'), ['*']);
        $response = new Response();
        $response->headers->setCookie(Cookie::create('embedded', 'value', 0, '/', null, true, true, false, Cookie::SAMESITE_NONE)->withPartitioned());
        $response->headers->setCookie(Cookie::create('plain', 'value'));

        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY)['']['/'];
        $this->assertTrue($cookies['embedded']->isPartitioned());
        $this->assertFalse($cookies['plain']->isPartitioned());
    }

    public function testCookieReadingSkipsSubReqs(): void
    {
        $listener = new SignedCookieListener($this->signer, ['*']);
        $request = Request::create('/', 'GET', [], ['foo' => 'bar']);

        $event = $this->createRequestEventWithKernel($this->kernel, $request, false);
        $listener->onKernelRequest($event);

        $this->assertSame('bar', $request->cookies->get('foo'));
    }

    public function testCookieWritingSkipsSubReqs(): void
    {
        $listener = new SignedCookieListener($this->signer, ['*']);
        $request = Request::create('/');

        $response = new Response();
        $response->headers->setCookie(Cookie::create('foo', 'bar'));

        $event = $this->createResponseEventWithKernel($this->kernel, $request, false, $response);
        $listener->onKernelResponse($event);

        $cookies = $response->headers->getCookies(ResponseHeaderBag::COOKIES_ARRAY);
        $this->assertSame('bar', $cookies['']['/']['foo']->getValue());
    }

    public function testWrittenSignatureIsDerivedFromTheCookieName(): void
    {
        $signedValue = $this->writeCookie(new Signer('secret', 'sha1'), 'foo', 'bar');

        $this->assertNotSame('bar.'.hash_hmac('sha1', 'bar', 'secret'), $signedValue);

        // pins the format: changing it invalidates every cookie signed so far
        $key = hash_hmac('sha256', 'nelmio_security.signed_cookie:foo', 'secret', true);
        $this->assertSame('bar.'.hash_hmac('sha1', 'bar', $key), $signedValue);
    }

    public function testSignedValueCannotBeMovedToAnotherCookie(): void
    {
        $signer = new Signer('secret', 'sha256');
        $signedValue = $this->writeCookie($signer, 'theme', 'admin');

        $this->assertSame(['theme' => 'admin'], $this->readCookies($signer, ['theme' => $signedValue]));
        $this->assertSame([], $this->readCookies($signer, ['role' => $signedValue]));
    }

    public function testCookieSignedWithThePlainSecretIsRemovedByDefault(): void
    {
        $signer = new Signer('secret', 'sha1');

        $this->assertSame([], $this->readCookies($signer, ['foo' => 'bar.'.hash_hmac('sha1', 'bar', 'secret')]));
    }

    public function testCookieSignedWithThePlainSecretIsKeptWhenEnabled(): void
    {
        $signer = new Signer('secret', 'sha1', null, '.', true);

        $this->assertSame(['foo' => 'bar'], $this->readCookies($signer, ['foo' => 'bar.'.hash_hmac('sha1', 'bar', 'secret')]));
        $this->assertSame([], $this->readCookies($signer, ['foo' => 'baz.'.hash_hmac('sha1', 'bar', 'secret')]));
    }

    /**
     * @dataProvider provideRoundTripValues
     */
    public function testWrittenCookieIsReadBack(?string $value, string $expected): void
    {
        $signer = new Signer('secret', 'sha256');

        $signedValue = $this->writeCookie($signer, 'foo', $value);

        $this->assertSame(['foo' => $expected, 'unsigned' => 'kept'], $this->readCookies($signer, ['foo' => $signedValue, 'unsigned' => 'kept'], ['foo']));
        $this->assertSame(['foo' => $expected], $this->readCookies($signer, ['foo' => $signedValue]));
    }

    public static function provideRoundTripValues(): array
    {
        return [
            ['bar', 'bar'],
            ['with.separator', 'with.separator'],
            ['', ''],
            [null, ''],
        ];
    }

    public function testCustomSignerIsStillSupported(): void
    {
        $signer = new class implements SignerInterface {
            public function getSignedValue(string $value, ?string $signature = null): string
            {
                return $value.'|'.($signature ?? strrev($value));
            }

            public function verifySignedValue(string $signedValue): bool
            {
                $parts = explode('|', $signedValue);

                return 2 === \count($parts) && $parts[1] === strrev($parts[0]);
            }

            public function getVerifiedRawValue(string $signedValue): string
            {
                return explode('|', $signedValue)[0];
            }
        };

        $listener = new SignedCookieListener($signer, ['*']);

        $response = new Response();
        $response->headers->setCookie(Cookie::create('foo', 'bar'));
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));
        $this->assertSame('bar|rab', $response->headers->getCookies()[0]->getValue());

        $request = Request::create('/', 'GET', [], ['foo' => 'bar|rab', 'forged' => 'bar|bar']);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));
        $this->assertSame(['foo' => 'bar'], $request->cookies->all());
    }

    private function writeCookie(Signer $signer, string $name, ?string $value): string
    {
        $listener = new SignedCookieListener($signer, ['*']);
        $response = new Response();
        $response->headers->setCookie(Cookie::create($name, $value));

        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        return (string) $response->headers->getCookies()[0]->getValue();
    }

    /**
     * @param array<string, string> $cookies
     * @param list<string>          $signedCookieNames
     *
     * @return array<string, mixed>
     */
    private function readCookies(Signer $signer, array $cookies, array $signedCookieNames = ['*']): array
    {
        $listener = new SignedCookieListener($signer, $signedCookieNames);
        $request = Request::create('/', 'GET', [], $cookies);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        return $request->cookies->all();
    }
}
