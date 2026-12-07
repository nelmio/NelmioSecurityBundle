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

use Nelmio\SecurityBundle\DependencyInjection\NelmioSecurityExtension;
use Nelmio\SecurityBundle\EventListener\FlexibleSslListener;
use Nelmio\SecurityBundle\EventListener\SignedCookieListener;
use Nelmio\SecurityBundle\Signer;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Runs both listeners in the order the bundle registers them.
 */
class FlexibleSslWithSignedCookiesTest extends ListenerTestCase
{
    /**
     * @param list<string>|null $signedCookieNames
     */
    #[DataProvider('provideSignedCookieNames')]
    public function testLoggedInUserIsSentToHttps(?array $signedCookieNames): void
    {
        $dispatcher = $this->createDispatcher($signedCookieNames);

        $authCookie = $this->logIn($dispatcher);

        $request = Request::create('http://localhost/account', 'GET', [], ['auth' => $authCookie]);
        $event = $this->createRequestEvent($request, true);
        $dispatcher->dispatch($event, KernelEvents::REQUEST);

        $this->assertTrue($event->hasResponse(), 'The request made over HTTP by a logged-in user is redirected.');
        $this->assertSame('https://localhost/account', $event->getResponse()->headers->get('Location'));
    }

    public static function provideSignedCookieNames(): array
    {
        return [
            'every cookie is signed' => [['*']],
            'the auth cookie is signed' => [['auth']],
            'another cookie is signed' => [['other']],
            'signed cookies are disabled' => [null],
        ];
    }

    #[DataProvider('provideForgedAuthCookies')]
    public function testUnsignedAuthCookieDoesNotRedirectWhenItMustBeSigned(string $authCookie): void
    {
        $dispatcher = $this->createDispatcher(['*']);

        $request = Request::create('http://localhost/account', 'GET', [], ['auth' => $authCookie]);
        $event = $this->createRequestEvent($request, true);
        $dispatcher->dispatch($event, KernelEvents::REQUEST);

        $this->assertFalse($event->hasResponse());
        $this->assertFalse($request->cookies->has('auth'));
    }

    public static function provideForgedAuthCookies(): array
    {
        return [['1'], ['1.forged'], ['0']];
    }

    public function testAnonymousVisitorStaysOnHttp(): void
    {
        $dispatcher = $this->createDispatcher(['*']);

        $event = $this->createRequestEvent(Request::create('http://localhost/'), true);
        $dispatcher->dispatch($event, KernelEvents::REQUEST);

        $this->assertFalse($event->hasResponse());
    }

    private function logIn(EventDispatcher $dispatcher): string
    {
        $response = new Response();
        $event = $this->createResponseEvent(Request::create('https://localhost/login_check', 'POST'), true, $response);
        $dispatcher->dispatch($event, KernelEvents::RESPONSE);

        foreach ($response->headers->getCookies() as $cookie) {
            if ('auth' === $cookie->getName()) {
                return (string) $cookie->getValue();
            }
        }

        $this->fail('No "auth" cookie was set on login.');
    }

    /**
     * @param list<string>|null $signedCookieNames
     */
    private function createDispatcher(?array $signedCookieNames): EventDispatcher
    {
        $config = ['flexible_ssl' => ['enabled' => true]];
        if (null !== $signedCookieNames) {
            $config['signed_cookie'] = ['names' => $signedCookieNames, 'hash_algo' => 'sha256'];
        }

        $container = new ContainerBuilder();
        (new NelmioSecurityExtension())->load([$config], $container);

        $dispatcher = new EventDispatcher();
        $flexibleSslListener = new FlexibleSslListener('auth', false, $dispatcher);
        $listeners = ['nelmio_security.flexible_ssl_listener' => $flexibleSslListener];
        if (null !== $signedCookieNames) {
            $listeners['nelmio_security.signed_cookie_listener'] = new SignedCookieListener(new Signer('secret', 'sha256'), $signedCookieNames);
        }

        foreach ($listeners as $id => $listener) {
            foreach ($container->getDefinition($id)->getTag('kernel.event_listener') as $tag) {
                $this->assertIsArray($tag);
                $event = $tag['event'] ?? null;
                $method = $tag['method'] ?? null;
                $priority = $tag['priority'] ?? 0;
                $this->assertIsString($event);
                $this->assertIsString($method);
                $this->assertIsInt($priority);

                if (\in_array($event, ['kernel.request', 'kernel.response'], true)) {
                    $dispatcher->addListener($event, [$listener, $method], $priority);
                }
            }
        }

        // what onLogin() does once the user is authenticated
        $dispatcher->addListener(KernelEvents::RESPONSE, [$flexibleSslListener, 'onPostLoginKernelResponse'], -1000);

        return $dispatcher;
    }
}
