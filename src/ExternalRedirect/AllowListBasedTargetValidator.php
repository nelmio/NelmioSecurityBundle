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

namespace Nelmio\SecurityBundle\ExternalRedirect;

final class AllowListBasedTargetValidator implements TargetValidator
{
    private ?string $allowList;

    /**
     * @param array<string|array<string, mixed>>|string|null $allowList The allowed hosts, each a host name allowed with its
     *                                                                  subdomains, ["example.org" => ["subdomains" => false]]
     *                                                                  or ["host" => "example.org", "subdomains" => false];
     *                                                                  or a regular expression matching the allowed hosts
     *
     * @throws \InvalidArgumentException When an allowed host is invalid
     */
    public function __construct($allowList = null)
    {
        if (\is_array($allowList)) {
            if ([] !== $allowList) {
                $allowList = AllowedHosts::toPattern(array_map(static function ($entry): array {
                    return AllowedHosts::validate(AllowedHosts::expand($entry), 'write it "example.org" or ["host" => "example.org", "subdomains" => false].');
                }, array_values($allowList)));
            } else {
                $allowList = null;
            }
        }

        $this->allowList = $allowList;
    }

    public function isTargetAllowed(string $targetUrl): bool
    {
        if (null === $this->allowList || '' === $this->allowList) {
            return false;
        }

        $host = parse_url($targetUrl, \PHP_URL_HOST);

        if (!\is_string($host)) {
            throw new \InvalidArgumentException(\sprintf('Url "%s" does not contain a host name.', $targetUrl));
        }

        return preg_match('{^'.$this->allowList.'$}i', $host) > 0;
    }
}
