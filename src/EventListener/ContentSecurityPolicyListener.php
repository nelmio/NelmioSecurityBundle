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

use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSetBuilderInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGeneratorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpKernel\DataCollector\DumpDataCollector;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class ContentSecurityPolicyListener extends AbstractContentTypeRestrictableListener
{
    /**
     * A nonce source as the CSP grammar defines it (base64 or base64url), of at least 128 bits.
     */
    private const NONCE_PATTERN = '#^[A-Za-z0-9+/_-]{22,128}={0,2}$#D';

    private DirectiveSetBuilderInterface $reportDirectiveSetBuilder;
    private DirectiveSetBuilderInterface $enforceDirectiveSetBuilder;

    /**
     * @var list<string>
     */
    private array $hosts;
    private ?string $scriptNonce = null;
    private ?string $styleNonce = null;

    /**
     * @var array<string, list<string>>|null
     */
    private ?array $sha = null;
    private NonceGeneratorInterface $nonceGenerator;
    private ShaComputerInterface $shaComputer;
    private ?RequestMatcherInterface $requestMatcher;
    private ?DumpDataCollector $dumpDataCollector;
    private ?string $scriptNonceRequestHeader;
    private ?string $styleNonceRequestHeader;

    /**
     * The nonces the page sent back in the request headers, once validated.
     */
    private ?string $requestScriptNonce = null;
    private ?string $requestStyleNonce = null;

    /**
     * @param list<string> $hosts
     * @param list<string> $contentTypes
     * @param string|null  $scriptNonceRequestHeader the request header a page sends its script nonce back in, to have it reused
     * @param string|null  $styleNonceRequestHeader  the request header a page sends its style nonce back in, to have it reused
     */
    public function __construct(
        DirectiveSetBuilderInterface $reportDirectiveSetBuilder,
        DirectiveSetBuilderInterface $enforceDirectiveSetBuilder,
        NonceGeneratorInterface $nonceGenerator,
        ShaComputerInterface $shaComputer,
        array $hosts = [],
        array $contentTypes = [],
        ?RequestMatcherInterface $requestMatcher = null,
        ?DumpDataCollector $dumpDataCollector = null,
        ?string $scriptNonceRequestHeader = null,
        ?string $styleNonceRequestHeader = null
    ) {
        if (null !== $scriptNonceRequestHeader && null !== $styleNonceRequestHeader && 0 === strcasecmp($scriptNonceRequestHeader, $styleNonceRequestHeader)) {
            throw new \InvalidArgumentException('Scripts and styles need two distinct nonce request headers.');
        }

        parent::__construct($contentTypes);
        $this->reportDirectiveSetBuilder = $reportDirectiveSetBuilder;
        $this->enforceDirectiveSetBuilder = $enforceDirectiveSetBuilder;
        $this->hosts = $hosts;
        $this->nonceGenerator = $nonceGenerator;
        $this->shaComputer = $shaComputer;
        $this->requestMatcher = $requestMatcher;
        $this->dumpDataCollector = $dumpDataCollector;
        $this->scriptNonceRequestHeader = $scriptNonceRequestHeader;
        $this->styleNonceRequestHeader = $styleNonceRequestHeader;
    }

    public function onKernelRequest(RequestEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        // the previous request may have ended without a response reaching this listener
        $this->reset();
        $this->sha = [];

        $this->requestScriptNonce = $this->readRequestNonce($e->getRequest(), $this->scriptNonceRequestHeader);
        $this->requestStyleNonce = $this->readRequestNonce($e->getRequest(), $this->styleNonceRequestHeader);
    }

    /**
     * Forgets the nonces and signatures collected so far.
     */
    public function reset(): void
    {
        $this->styleNonce = null;
        $this->scriptNonce = null;
        $this->requestScriptNonce = null;
        $this->requestStyleNonce = null;
        $this->sha = null;
    }

    /**
     * Adds a signature, the hash of an inline script or style, to a directive of the policies of the
     * current response. It is sent between quotes: it only holds letters, digits, "+", "/", "=", "-" and "_".
     */
    public function addSha(string $directive, string $sha): void
    {
        // What follows a quote would be read as another source or directive
        if (1 !== preg_match('/^[A-Za-z0-9+\/=_-]+$/D', $sha)) {
            throw new \InvalidArgumentException('A CSP signature only holds letters, digits, "+", "/", "=", "-" and "_": it is sent between quotes.');
        }

        if (null === $this->sha) {
            // We're not in a request context, probably in a worker
            // let's disable it to avoid memory leak
            return;
        }

        $this->sha[$directive][] = $sha;
    }

    public function addScript(string $html): void
    {
        if (null === $this->sha) {
            // We're not in a request context, probably in a worker
            // let's disable it to avoid memory leak
            return;
        }

        $this->sha['script-src'][] = $this->shaComputer->computeForScript($html);
    }

    public function addStyle(string $html): void
    {
        if (null === $this->sha) {
            // We're not in a request context, probably in a worker
            // let's disable it to avoid memory leak
            return;
        }

        $this->sha['style-src'][] = $this->shaComputer->computeForStyle($html);
    }

    /**
     * Returns the nonce of the given usage for the current response, generating it on first use,
     * unless the page sent it back in the request header of that usage.
     * Scripts and styles get distinct nonces: a nonce exposed in a style element cannot authorize
     * a script.
     */
    public function getNonce(string $usage): string
    {
        if ('script' === $usage) {
            return $this->scriptNonce ??= $this->requestScriptNonce ?? $this->nonceGenerator->generate();
        }

        if ('style' === $usage) {
            return $this->styleNonce ??= $this->requestStyleNonce ?? $this->nonceGenerator->generate();
        }

        throw new \InvalidArgumentException('Invalid usage provided');
    }

    public function onKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $request = $e->getRequest();
        $response = $e->getResponse();

        // The policy is decided now: a change made later would be lost
        $changes = PolicyChanges::of($request);
        $changes->seal();

        if ($response->isRedirection()) {
            self::dropChanges($changes, 'Not sent on redirects.');
            $this->reset();

            return;
        }

        // the nonces in the markup depend on the request headers: a cache must not hand them to another client
        if (null !== $this->scriptNonceRequestHeader && null !== $this->scriptNonce) {
            $response->setVary($this->scriptNonceRequestHeader, false);
        }
        if (null !== $this->styleNonceRequestHeader && null !== $this->styleNonce) {
            $response->setVary($this->styleNonceRequestHeader, false);
        }

        if (null !== $this->requestMatcher) {
            $match = $this->requestMatcher->matches($request);
        } else {
            $match = ([] === $this->hosts || \in_array($e->getRequest()->getHost(), $this->hosts, true)) && $this->isContentTypeValid($response);
        }

        if ($match && !$this->hasDumpedData()) {
            $signatures = $this->sha;
            if (null !== $this->scriptNonce) {
                $signatures['script-src'][] = 'nonce-'.$this->scriptNonce;
            }
            if (null !== $this->styleNonce) {
                $signatures['style-src'][] = 'nonce-'.$this->styleNonce;
            }

            if (!$response->headers->has('Content-Security-Policy-Report-Only')) {
                $response->headers->add($this->buildHeaders($request, self::buildPolicy($this->reportDirectiveSetBuilder, $changes, PolicyChange::REPORT), true, $signatures));
            } else {
                $changes->drop(PolicyChange::REPORT, 'The response already carries a Content-Security-Policy-Report-Only header, which is left untouched.');
            }
            if (!$response->headers->has('Content-Security-Policy')) {
                $response->headers->add($this->buildHeaders($request, self::buildPolicy($this->enforceDirectiveSetBuilder, $changes, PolicyChange::ENFORCE), false, $signatures));
            } else {
                $changes->drop(PolicyChange::ENFORCE, 'The response already carries a Content-Security-Policy header, which is left untouched.');
            }
        } elseif ($match) {
            self::dropChanges($changes, 'The response carries the output of dump(), and is sent without a policy.');
        } else {
            self::dropChanges($changes, null !== $this->requestMatcher ? 'csp.request_matcher leaves the request out.' : 'csp.hosts or csp.content_types leave the response out.');
        }

        $this->reset();
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onKernelRequest', 512],
            KernelEvents::RESPONSE => 'onKernelResponse',
        ];
    }

    /**
     * Builds the policy of the response, with the changes made to it. The builder may hand the
     * same policy to every request: it is changed on a copy.
     *
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $policy
     */
    private static function buildPolicy(DirectiveSetBuilderInterface $builder, PolicyChanges $changes, string $policy): DirectiveSet
    {
        $directiveSet = $builder->buildDirectiveSet();

        if ($changes->concern($policy)) {
            $directiveSet = clone $directiveSet;
            $changes->applyTo($directiveSet, $policy);
        }

        return $directiveSet;
    }

    private static function dropChanges(PolicyChanges $changes, string $reason): void
    {
        $changes->drop(PolicyChange::ENFORCE, $reason);
        $changes->drop(PolicyChange::REPORT, $reason);
    }

    /**
     * Returns the nonce the page sent back in the given header, so that the markup of the response
     * matches the policy of the page it is inserted in. The value goes into the policy and into the
     * markup: anything but a nonce is ignored.
     */
    private function readRequestNonce(Request $request, ?string $header): ?string
    {
        if (null === $header) {
            return null;
        }

        $nonce = $request->headers->get($header);

        return null !== $nonce && 1 === preg_match(self::NONCE_PATTERN, $nonce) ? $nonce : null;
    }

    /**
     * The output of the var-dumper is made of inline scripts and styles, which any policy worth
     * setting blocks. A response carrying a dump therefore goes out without a policy, the same way
     * the web profiler drops its own.
     */
    private function hasDumpedData(): bool
    {
        return null !== $this->dumpDataCollector && $this->dumpDataCollector->getDumpsCount() > 0;
    }

    /**
     * @param array<string, list<string>>|null $signatures
     *
     * @return array<string, string>
     */
    private function buildHeaders(
        Request $request,
        DirectiveSet $directiveSet,
        bool $reportOnly,
        ?array $signatures = null
    ): array {
        // $signatures might be null if no KernelEvents::REQUEST has been triggered.
        // for instance if a security.authentication.failure has been dispatched
        $headerValue = $directiveSet->buildHeaderValue($request, $signatures);

        if ('' === $headerValue) {
            return [];
        }

        return [
            'Content-Security-Policy'.($reportOnly ? '-Report-Only' : '') => $headerValue,
        ];
    }
}
