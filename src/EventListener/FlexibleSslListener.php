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

namespace Nelmio\SecurityBundle\EventListener;

use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;
use Symfony\Component\Security\Http\Event\LogoutEvent;

final class FlexibleSslListener
{
    private string $cookieName;
    private bool $unsecuredLogout;
    private EventDispatcherInterface $dispatcher;
    private bool $loginPending = false;

    public function __construct(string $cookieName, bool $unsecuredLogout, EventDispatcherInterface $dispatcher)
    {
        $this->cookieName = $cookieName;
        $this->unsecuredLogout = $unsecuredLogout;
        $this->dispatcher = $dispatcher;
    }

    public function onKernelRequest(RequestEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        // The response of the last login never reached this listener, when its worker was stopped for
        // instance: that login must not apply to the response of this request
        if ($this->loginPending) {
            $this->dispatcher->removeListener('kernel.response', [$this, 'onPostLoginKernelResponse']);
            $this->loginPending = false;
        }

        $request = $e->getRequest();

        // force users to use ssl if the auth cookie is present
        if ('1' === $request->cookies->get($this->cookieName) && !$request->isSecure()) {
            $e->setResponse(new RedirectResponse('https://'.substr($request->getUri(), 7)));
        }
    }

    public function onLogin(InteractiveLoginEvent $e): void
    {
        if ($this->loginPending) {
            return;
        }

        $this->loginPending = true;
        $this->dispatcher->addListener('kernel.response', [$this, 'onPostLoginKernelResponse'], -1000);
    }

    public function onPostLoginKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        // The login ends with its request: when the kernel serves several requests (FrankenPHP worker mode,
        // RoadRunner, Swoole), a listener left registered would handle the responses of every later request
        $this->dispatcher->removeListener('kernel.response', [$this, 'onPostLoginKernelResponse']);
        $this->loginPending = false;

        $response = $e->getResponse();

        $longestExpire = 0;
        foreach ($response->headers->getCookies() as $cookie) {
            // find longest expiration time
            $longestExpire = max($longestExpire, $cookie->getExpiresTime());
            if (!$cookie->isSecure()) {
                // force existing cookies (remember-me most likely) to be secure
                $response->headers->setCookie($cookie->withSecure(true));
            }
        }

        if (null === $e->getRequest()->cookies->get($this->cookieName)) {
            // set the auth cookie: not secure, as it must reach the pages served over HTTP to have them
            // redirect to HTTPS, but hidden from scripts, which have no use for it
            $response->headers->setCookie(new Cookie(
                $this->cookieName,
                '1',
                $longestExpire,
                '/',
                null,
                false,
                true,
                false,
                Cookie::SAMESITE_LAX
            ));
        }

        $sessionId = session_id();
        $sessionName = session_name();
        if (false === $sessionId || '' === $sessionId || false === $sessionName) {
            // no session: an empty value would make the browser delete its session cookie
            return;
        }

        // force session cookie to be secure
        $params = session_get_cookie_params();
        // keep the configured policy: forcing "lax" would weaken a session cookie configured as "strict"
        $sameSite = strtolower($params['samesite']);
        if (!\in_array($sameSite, [Cookie::SAMESITE_STRICT, Cookie::SAMESITE_NONE], true)) {
            $sameSite = Cookie::SAMESITE_LAX;
        }
        $response->headers->setCookie(new Cookie(
            $sessionName,
            $sessionId,
            $params['lifetime'] > 0 ? time() + $params['lifetime'] : 0,
            $params['path'],
            $params['domain'],
            true,
            $params['httponly'],
            false,
            $sameSite
        ));
    }

    public function onLogout(LogoutEvent $e): void
    {
        $response = $e->getResponse();

        if (null === $response) {
            return;
        }

        $this->doLogout($response);
    }

    private function doLogout(Response $response): void
    {
        if ($this->unsecuredLogout && null !== $response->headers->get('Location')) {
            $location = $response->headers->get('Location');
            $response->headers->set('Location', preg_replace('/^https/', 'http', $location));
        }

        $response->headers->clearCookie($this->cookieName);
    }
}
