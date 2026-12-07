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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Symfony\Component\HttpFoundation\Request;

final class DomainsRegexNoiseDetector implements NoiseDetectorInterface
{
    public function match(Report $report, Request $request): bool
    {
        // matched against the host only: the rest of the URI is chosen by whoever caused the violation
        static $patterns = [
            '/\.pinterest\.com$/',
            '/\.prestadb\.net$/',
            '/\.akamaihd\.net$/',
            '/\.cmptch\.com$/',
            '/\.dnsqa\.me$/',
            '/\.grammarly\.io$/',
            '/\.hwcdn\.net$/',
            '/\.tlscdn\.com$/',
            '/\.visadd\.com$/',
            '/\.youdao\.com$/',
            '/^\*\.capgemini\.com$/',
            '/\.dnsqa2016\.com$/',
            '/\.jollywallet\.com$/',
            '/\.dnsqa365\.[a-z0-9-]+$/',
            '/\.dnsqa\.[a-z0-9-]+$/',
            '/^\d+\.media\.tumblr\.com$/',
            '/^www\.alldebrid\.fr$/',
            '/\.blogspot\.com$/',
            '/^bit\.ly$/',
            '/^browser\.gwdang\.com$/',
        ];

        if (null === $uri = $report->getUri()) {
            return false;
        }

        $parts = parse_url($uri);

        if (!\is_array($parts) || !isset($parts['scheme'], $parts['host']) || !\in_array($parts['scheme'], ['http', 'https'], true)) {
            return false;
        }

        foreach ($patterns as $pattern) {
            if (1 === preg_match($pattern, $parts['host'])) {
                return true;
            }
        }

        return false;
    }
}
