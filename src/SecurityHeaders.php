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

namespace Nelmio\SecurityBundle;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Changes the security headers of the current response, on top of the configuration.
 *
 * The changes are kept on the main request: they end with it, and a fragment rendered in a
 * sub-request changes the response of the page it belongs to. Without a main request, as in a
 * command, they do nothing.
 */
final class SecurityHeaders
{
    private RequestStack $requestStack;
    private ?ContentSecurityPolicyListener $cspListener;

    public function __construct(RequestStack $requestStack, ?ContentSecurityPolicyListener $cspListener = null)
    {
        $this->requestStack = $requestStack;
        $this->cspListener = $cspListener;
    }

    /**
     * Adds sources to a directive of the Content Security Policy of the response.
     *
     * The sources are added to the value the browser applies to the directive: when the directive
     * is not set, to the value of the directive it falls back to. Adding never restricts the policy.
     * The sources that weaken a directive as a whole are refused: 'unsafe-inline', 'unsafe-eval',
     * 'unsafe-hashes', 'strict-dynamic', 'none', nonces (use getCspNonce()), "*" and the sources
     * with "*" as host, the schemes http:, https:, ws: and wss: without a host, and data: in
     * default-src and the script-src directives. Set the whole value of the directive with
     * setCspDirective() to make such a change.
     *
     * @param string|list<string> $sources one source, or a list of them; keywords are quoted for you
     * @param string|null         $policy  "enforce", "report", or null for both
     *
     * @throws \InvalidArgumentException when the directive does not take sources, or a source is refused
     * @throws \LogicException           once the policy of the response is built
     */
    public function addCspSource(string $directive, $sources, ?string $policy = null): void
    {
        $this->addCspChange(PolicyChange::add($directive, $sources, $policy, self::describeCaller(__FUNCTION__)));
    }

    /**
     * Replaces the value of a directive of the Content Security Policy of the response.
     *
     * @param string|list<string>|true $value  the sources or tokens, as in the header or as a list;
     *                                         true for a directive that takes no value
     * @param string|null              $policy "enforce", "report", or null for both
     *
     * @throws \InvalidArgumentException when the value does not fit the directive
     * @throws \LogicException           once the policy of the response is built
     */
    public function setCspDirective(string $directive, $value, ?string $policy = null): void
    {
        $this->addCspChange(PolicyChange::set($directive, $value, $policy, self::describeCaller(__FUNCTION__)));
    }

    /**
     * Returns the nonce of the response for scripts or styles, as the csp_nonce() Twig function
     * does. Without a Content Security Policy, it is a random value that no policy refers to.
     *
     * @param string $usage "script" or "style"
     */
    public function getCspNonce(string $usage): string
    {
        if (null !== $this->cspListener) {
            return $this->cspListener->getNonce($usage);
        }

        if ('script' !== $usage && 'style' !== $usage) {
            throw new \InvalidArgumentException('Invalid usage provided');
        }

        return base64_encode(random_bytes(16));
    }

    /**
     * @internal records a change made by an attribute or a Twig function
     *
     * @throws \LogicException once the policy of the response is built
     */
    public function addCspChange(PolicyChange $change): void
    {
        $request = $this->requestStack->getMainRequest();
        if (null === $request) {
            return;
        }

        PolicyChanges::of($request)->add($change);
    }

    private static function describeCaller(string $method): string
    {
        $frame = debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS, 2)[1] ?? [];

        return isset($frame['file'], $frame['line'])
            ? \sprintf('SecurityHeaders::%s() in %s:%d', $method, $frame['file'], $frame['line'])
            : \sprintf('SecurityHeaders::%s()', $method);
    }
}
