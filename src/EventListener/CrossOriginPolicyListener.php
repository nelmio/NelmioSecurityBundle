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

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

/**
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class CrossOriginPolicyListener
{
    /**
     * @var array<string, array{coep?: string, coop?: string, corp?: string, report_only?: bool, report_to?: string|null}>
     */
    private array $paths;

    /**
     * @param array<string, array{coep?: string, coop?: string, corp?: string, report_only?: bool, report_to?: string|null}> $paths
     */
    public function __construct(array $paths)
    {
        $this->paths = $paths;
    }

    public function onKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $response = $e->getResponse();

        if ($response->isRedirection()) {
            return;
        }

        $request = $e->getRequest();

        // The query string is left out: whoever builds the link controls it, and could use it to select a rule
        $currentPath = $request->getRequestUri();
        if (false !== $pos = strpos($currentPath, '?')) {
            $currentPath = substr($currentPath, 0, $pos);
        }
        if ('' === $currentPath) {
            $currentPath = '/';
        }

        // The router decodes the path, and reads the one that follows the front controller: the rules are
        // matched against these as well, otherwise an encoded character or the name of the front controller
        // in the URL would move the request out of the rule written for its path
        $candidates = array_unique([$currentPath, rawurldecode($currentPath), rawurldecode($request->getPathInfo())]);

        foreach ($this->paths as $path => $options) {
            if (self::matchesOneOf($path, $candidates)) {
                $reportOnly = $options['report_only'] ?? false;
                $reportTo = $options['report_to'] ?? null;
                $suffix = null !== $reportTo ? '; report-to="'.$reportTo.'"' : '';

                if (isset($options['coep'])) {
                    self::setUnlessPresent($response, $reportOnly ? 'Cross-Origin-Embedder-Policy-Report-Only' : 'Cross-Origin-Embedder-Policy', $options['coep'].$suffix);
                }

                if (isset($options['coop'])) {
                    self::setUnlessPresent($response, $reportOnly ? 'Cross-Origin-Opener-Policy-Report-Only' : 'Cross-Origin-Opener-Policy', $options['coop'].$suffix);
                }

                // CORP has no report-only variant, nor a reporting group
                if (isset($options['corp'])) {
                    self::setUnlessPresent($response, 'Cross-Origin-Resource-Policy', $options['corp']);
                }

                return;
            }
        }
    }

    /**
     * @param array<string> $candidates
     */
    private static function matchesOneOf(string $pattern, array $candidates): bool
    {
        foreach ($candidates as $candidate) {
            if (1 === preg_match('{'.$pattern.'}i', $candidate)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The header the application set for this response wins.
     */
    private static function setUnlessPresent(Response $response, string $header, string $value): void
    {
        if (!$response->headers->has($header)) {
            $response->headers->set($header, $value);
        }
    }
}
