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

                // Handle COEP
                if (isset($options['coep'])) {
                    $coepValue = $options['coep'];
                    if (null !== $reportTo) {
                        $coepValue .= '; report-to="'.$reportTo.'"';
                    }
                    $coepHeader = $reportOnly ? 'Cross-Origin-Embedder-Policy-Report-Only' : 'Cross-Origin-Embedder-Policy';
                    $response->headers->set($coepHeader, $coepValue);
                }

                // Handle COOP
                if (isset($options['coop'])) {
                    $coopValue = $options['coop'];
                    if (null !== $reportTo) {
                        $coopValue .= '; report-to="'.$reportTo.'"';
                    }
                    $coopHeader = $reportOnly ? 'Cross-Origin-Opener-Policy-Report-Only' : 'Cross-Origin-Opener-Policy';
                    $response->headers->set($coopHeader, $coopValue);
                }

                // Handle CORP (no report-only or report-to)
                if (isset($options['corp'])) {
                    $response->headers->set('Cross-Origin-Resource-Policy', $options['corp']);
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
}
