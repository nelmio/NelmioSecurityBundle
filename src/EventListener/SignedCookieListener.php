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

use Nelmio\SecurityBundle\Signer\CookieSignerInterface;
use Nelmio\SecurityBundle\Signer\SignerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

final class SignedCookieListener
{
    private const NAME_CHARS = ['=', ',', ';', ' ', "\t", "\r", "\n", "\v", "\f"];
    private const ENCODED_NAME_CHARS = ['%3D', '%2C', '%3B', '%20', '%09', '%0D', '%0A', '%0B', '%0C'];

    private SignerInterface $signer;

    /**
     * @var list<string>|true
     */
    private $signedCookieNames;

    /**
     * @param list<string> $signedCookieNames
     */
    public function __construct(SignerInterface $signer, array $signedCookieNames)
    {
        $this->signer = $signer;
        if (\in_array('*', $signedCookieNames, true)) {
            $this->signedCookieNames = true;
        } else {
            $this->signedCookieNames = $signedCookieNames;
        }
    }

    public function onKernelRequest(RequestEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $request = $e->getRequest();
        $sentCookies = $this->indexSentCookies($request);

        foreach ($this->getCookieKeys($request, null !== $sentCookies) as $key) {
            if (!$request->cookies->has($key)) {
                continue;
            }

            $signedValue = (string) $request->cookies->get($key, '');
            $value = null;
            foreach (null === $sentCookies ? [$key] : $this->getSentNames($sentCookies, $key, $signedValue) as $name) {
                $value = $this->verify($name, $signedValue);
                if (null !== $value) {
                    break;
                }
            }

            if (null !== $value) {
                $request->cookies->set($key, $value);
            } else {
                $request->cookies->remove($key);
            }
        }
    }

    public function onKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $response = $e->getResponse();

        foreach ($response->headers->getCookies() as $cookie) {
            if (true === $this->signedCookieNames || \in_array($cookie->getName(), $this->signedCookieNames, true)) {
                $response->headers->removeCookie($cookie->getName(), $cookie->getPath(), $cookie->getDomain());
                $signedCookie = $cookie->withValue($this->sign($cookie->getName(), (string) $cookie->getValue()));
                $response->headers->setCookie($signedCookie);
            }
        }
    }

    /**
     * @return list<string> the keys of the cookies to verify in the request
     */
    private function getCookieKeys(Request $request, bool $withPhpKeys): array
    {
        if (true === $this->signedCookieNames) {
            return array_map('strval', $request->cookies->keys());
        }

        if (!$withPhpKeys) {
            return $this->signedCookieNames;
        }

        $keys = $this->signedCookieNames;
        foreach ($this->signedCookieNames as $name) {
            foreach (self::getPhpKeys($name) as $key) {
                $keys[] = $key;
            }
        }

        return array_values(array_unique($keys));
    }

    /**
     * Reads the cookies from the Cookie header, where they keep the name the browser stored them under, and
     * indexes them by the keys the request may hold them under.
     *
     * @return array<string, list<array{string, string}>>|null name and value of the cookies, by key; null when
     *                                                         the request has no Cookie header
     */
    private function indexSentCookies(Request $request): ?array
    {
        $header = implode(';', $request->headers->all('cookie'));
        if ('' === trim($header)) {
            return null;
        }

        $index = [];
        // PHP only splits the header on ";" and only trims the start of each name
        foreach (explode(';', $header) as $pair) {
            $pair = ltrim($pair, " \t\n\r\v\f");
            $separator = strpos($pair, '=');
            $name = false === $separator ? $pair : substr($pair, 0, $separator);
            if ('' === $name) {
                continue;
            }

            $sent = [$name, false === $separator ? '' : substr($pair, $separator + 1)];
            foreach (array_unique(array_merge([$name], self::getPhpKeys($name))) as $key) {
                $index[$key][] = $sent;
            }
        }

        return $index;
    }

    /**
     * @param array<string, list<array{string, string}>> $sentCookies
     *
     * @return list<string> the names under which the browser sent the value the request holds under this key
     */
    private function getSentNames(array $sentCookies, string $key, string $value): array
    {
        $names = [];
        foreach ($sentCookies[$key] ?? [] as [$name, $sentValue]) {
            if ($value !== $sentValue && $value !== rawurldecode($sentValue)) {
                continue;
            }

            $names[] = $name;
            // Symfony encodes the reserved characters of a cookie name: "my pref" is sent as "my%20pref"
            $names[] = str_replace(self::ENCODED_NAME_CHARS, self::NAME_CHARS, $name);
        }

        return array_values(array_unique($names));
    }

    /**
     * PHP replaces "." and " " with "_" in the names of $_COOKIE, and so does it with a "[" that no "]" closes:
     * PHP 8 with every "[" of the name, PHP 7 with the first one only, after which it stops replacing.
     *
     * @return list<string> the keys of $_COOKIE under which PHP may put a cookie sent under this name
     */
    private static function getPhpKeys(string $name): array
    {
        $bracket = strpos($name, '[');
        if (false === $bracket) {
            return [strtr($name, ' .', '__')];
        }

        if (false !== strpos($name, ']', $bracket)) {
            // PHP turns the cookie into an array, which is never verified
            return [];
        }

        $php7Key = strtr(substr($name, 0, $bracket), ' .', '__').'_'.substr($name, $bracket + 1);

        return array_values(array_unique([strtr($name, ' .[', '___'), $php7Key]));
    }

    private function sign(string $name, string $value): string
    {
        if ($this->signer instanceof CookieSignerInterface) {
            return $this->signer->signCookie($name, $value);
        }

        return $this->signer->getSignedValue($value);
    }

    private function verify(string $name, string $signedValue): ?string
    {
        if ($this->signer instanceof CookieSignerInterface) {
            return $this->signer->verifyCookie($name, $signedValue);
        }

        if (!$this->signer->verifySignedValue($signedValue)) {
            return null;
        }

        return $this->signer->getVerifiedRawValue($signedValue);
    }
}
