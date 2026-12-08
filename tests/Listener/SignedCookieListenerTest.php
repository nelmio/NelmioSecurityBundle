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

    /**
     * PHP replaces "." and " " with "_" in the names of $_COOKIE: the signature of the cookie must still be
     * checked against the name it was issued for, which the browser sends back in the Cookie header.
     *
     * @dataProvider provideCookiesRenamedByPhp
     *
     * @param list<string> $signedCookieNames
     */
    public function testCookieRenamedByPhpIsReadBack(Cookie $cookie, string $phpName, array $signedCookieNames, string $scheme): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, $cookie, $scheme);
        $phpCookies = [$phpName => $this->decodeSentValue($sentCookie), 'theme' => 'dark'];
        $expected = ['*'] === $signedCookieNames
            ? [$phpName => $cookie->getValue()]
            : [$phpName => $cookie->getValue(), 'theme' => 'dark'];

        $this->assertSame($expected, $this->readSentCookies($signer, $sentCookie.'; theme=dark', $phpCookies, $signedCookieNames, $scheme));
    }

    public static function provideCookiesRenamedByPhp(): iterable
    {
        // the prefixes need HTTPS: __Host-Http- is the strictest (Secure, Path=/, no Domain, HttpOnly)
        yield '__Host-Http- prefix, all cookies signed' => [Cookie::create('__Host-Http-app.locale', 'fr', 0, '/', null, true, true), '__Host-Http-app_locale', ['*'], 'https'];
        yield '__Host-Http- prefix, listed by name' => [Cookie::create('__Host-Http-app.locale', 'fr', 0, '/', null, true, true), '__Host-Http-app_locale', ['__Host-Http-app.locale'], 'https'];
        yield '__Secure- prefix with a Domain' => [Cookie::create('__Secure-app.locale', 'fr', 0, '/', 'example.org', true), '__Secure-app_locale', ['*'], 'https'];
        // no prefix can be used over plain HTTP
        yield 'plain name over HTTP, all cookies signed' => [Cookie::create('app.locale', 'fr'), 'app_locale', ['*'], 'http'];
        yield 'plain name over HTTP, listed by name' => [Cookie::create('app.locale', 'fr'), 'app_locale', ['app.locale'], 'http'];
        yield 'unclosed bracket' => [Cookie::create('app[locale', 'fr'), 'app_locale', ['*'], 'http'];
        yield 'value encoded in the header' => [Cookie::create('app.locale', 'fr+be é;'), 'app_locale', ['*'], 'http'];
        // Symfony encodes the reserved characters of a name: "my pref" is sent as "my%20pref"
        yield 'name encoded by Symfony' => [Cookie::create('my pref', 'fr'), 'my%20pref', ['*'], 'http'];
    }

    public function testForgedCookieRenamedByPhpIsRemoved(): void
    {
        $signer = new Signer('secret', 'sha256');
        $forged = 'admin.'.hash_hmac('sha256', 'admin', 'secret');

        $this->assertSame([], $this->readSentCookies($signer, 'app.locale='.$forged, ['app_locale' => $forged]));
        $this->assertSame([], $this->readSentCookies($signer, 'app.locale='.$forged, ['app_locale' => $forged], ['app.locale']));
    }

    /**
     * A cookie whose name has no prefix can be set by a script or by a sibling domain. When PHP renames it
     * to the name of a prefixed cookie, it must not pass for that cookie, even with a value genuinely
     * signed for it, such as the session of the attacker's own account.
     *
     * @dataProvider provideNamesRenamedToASignedName
     *
     * @param list<string> $signedCookieNames
     */
    public function testCookieSentUnderAnotherNameIsRemoved(string $sentName, string $phpName, array $signedCookieNames): void
    {
        $signer = new Signer('secret', 'sha256');
        $signedValue = $this->decodeSentValue($this->sendBack($signer, Cookie::create($phpName, 'attacker-session', 0, '/', null, true, true)));

        $this->assertSame([], $this->readSentCookies($signer, $sentName.'='.rawurlencode($signedValue), [$phpName => $signedValue], $signedCookieNames));
    }

    public static function provideNamesRenamedToASignedName(): iterable
    {
        yield 'dots, all cookies signed' => ['..Http-sid', '__Http-sid', ['*']];
        yield 'dots, listed by name' => ['..Http-sid', '__Http-sid', ['__Http-sid']];
        yield 'space' => ['_ Http-sid', '__Http-sid', ['*']];
        yield 'unclosed bracket' => ['_[Http-sid', '__Http-sid', ['*']];
        // browsers match the prefixes case-insensitively, PHP only drops "..Host-" and "..Secure-"
        yield 'prefix in upper case' => ['..HOST-sid', '__HOST-sid', ['*']];
    }

    public function testOnlyTheCookieKeptByPhpIsVerified(): void
    {
        $signer = new Signer('secret', 'sha256');
        $victim = $this->sendBack($signer, Cookie::create('__Http-sid', 'victim-session', 0, '/', null, true, true));
        $attackerValue = $this->decodeSentValue($this->sendBack($signer, Cookie::create('__Http-sid', 'attacker-session', 0, '/', null, true, true)));
        $planted = '..Http-sid='.rawurlencode($attackerValue);

        // PHP keeps the first cookie of a name: the planted one when the browser sends it first
        $this->assertSame([], $this->readSentCookies($signer, $planted.'; '.$victim, ['__Http-sid' => $attackerValue]));
        $this->assertSame(['__Http-sid' => 'victim-session'], $this->readSentCookies($signer, $victim.'; '.$planted, ['__Http-sid' => $this->decodeSentValue($victim)]));
    }

    public function testCookieNotRenamedByTheRuntimeIsReadBack(): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, Cookie::create('app.locale', 'fr'));

        $this->assertSame(['app.locale' => 'fr'], $this->readSentCookies($signer, $sentCookie, ['app.locale' => $this->decodeSentValue($sentCookie)]));
        $this->assertSame(['app.locale' => 'fr'], $this->readSentCookies($signer, $sentCookie, ['app.locale' => $this->decodeSentValue($sentCookie)], ['app.locale']));
    }

    /**
     * @dataProvider provideKeysOfPhpVersions
     */
    public function testCookieWithAnUnclosedBracketIsReadBackUnderTheKeyOfEachPhpVersion(string $phpName): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, Cookie::create('a[b.c', 'fr'), 'http');

        $this->assertSame([$phpName => 'fr'], $this->readSentCookies($signer, $sentCookie, [$phpName => $this->decodeSentValue($sentCookie)], ['*'], 'http'));
    }

    public static function provideKeysOfPhpVersions(): iterable
    {
        yield 'PHP 7' => ['a_b.c'];
        yield 'PHP 8' => ['a_b_c'];
    }

    public function testSignedCookieAfterOtherCookiesInTheHeaderIsReadBack(): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, Cookie::create('app.locale', 'fr'), 'http');

        $this->assertSame(
            ['theme' => 'dark', 'app_locale' => 'fr'],
            $this->readSentCookies($signer, 'theme=dark; '.$sentCookie, ['theme' => 'dark', 'app_locale' => $this->decodeSentValue($sentCookie)], ['app.locale'], 'http'),
        );
    }

    public function testCookieWithANumericNameIsReadBack(): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, Cookie::create('42', 'fr'), 'http');

        $this->assertSame(['42' => 'fr'], $this->readSentCookies($signer, $sentCookie, ['42' => $this->decodeSentValue($sentCookie)], ['*'], 'http'));
    }

    public function testCookieListedUnderBothNamesIsVerifiedOnce(): void
    {
        $signer = new Signer('secret', 'sha256');
        $sentCookie = $this->sendBack($signer, Cookie::create('app.locale', 'fr'), 'http');

        $this->assertSame(['app_locale' => 'fr'], $this->readSentCookies($signer, $sentCookie, ['app_locale' => $this->decodeSentValue($sentCookie)], ['app.locale', 'app_locale'], 'http'));
    }

    public function testCookieNamedLikeThePhpKeyOfAListedNameIsKeptWithoutCookieHeader(): void
    {
        $this->assertSame(['app_locale' => 'unsigned'], $this->readCookies(new Signer('secret', 'sha256'), ['app_locale' => 'unsigned'], ['app.locale']));
    }

    /**
     * @return string the cookie as the browser sends it back in the Cookie header: "name=value"
     */
    private function sendBack(Signer $signer, Cookie $cookie, string $scheme = 'https'): string
    {
        $listener = new SignedCookieListener($signer, ['*']);
        $response = new Response();
        $response->headers->setCookie($cookie);

        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create($scheme.'://example.org/'), true, $response));

        return explode(';', (string) $response->headers->getCookies()[0], 2)[0];
    }

    private function decodeSentValue(string $sentCookie): string
    {
        return rawurldecode(explode('=', $sentCookie, 2)[1]);
    }

    /**
     * @param array<array-key, string> $phpCookies        the $_COOKIE array that PHP builds from the Cookie header
     * @param list<string>             $signedCookieNames
     *
     * @return array<string, mixed>
     */
    private function readSentCookies(Signer $signer, string $cookieHeader, array $phpCookies, array $signedCookieNames = ['*'], string $scheme = 'https'): array
    {
        $listener = new SignedCookieListener($signer, $signedCookieNames);
        $request = Request::create($scheme.'://example.org/', 'GET', [], $phpCookies, [], ['HTTP_COOKIE' => $cookieHeader]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        return $request->cookies->all();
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
