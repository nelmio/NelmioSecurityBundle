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

/**
 * Reads the entries of an allow list of redirect hosts, the same for the external_redirects.allow_list
 * option and the hosts of an ExternalRedirectResponse: "example.org", ["example.org" => ["subdomains" => false]]
 * or ["host" => "example.org", "subdomains" => false].
 *
 * @internal
 */
final class AllowedHosts
{
    /**
     * Turns "example.org" and ["example.org" => ["subdomains" => false]] into the "host" key and its options.
     *
     * @param mixed $entry
     *
     * @return mixed
     */
    public static function expand($entry)
    {
        if (\is_scalar($entry)) {
            return ['host' => (string) $entry];
        }

        if (!\is_array($entry) || 1 !== \count($entry)) {
            return $entry;
        }

        $host = array_key_first($entry);
        $options = $entry[$host];
        if (!\is_string($host) || 'host' === $host || 'subdomains' === $host) {
            return $entry;
        }
        if (null === $options) {
            return ['host' => $host];
        }
        if (!\is_array($options) || \array_key_exists('host', $options)) {
            return $entry;
        }

        return ['host' => $host] + $options;
    }

    /**
     * @param mixed  $entry An entry expanded by expand()
     * @param string $usage How to write an entry, appended to the error messages
     *
     * @return array{host: string, subdomains: bool}
     *
     * @throws \InvalidArgumentException
     */
    public static function validate($entry, string $usage): array
    {
        $unknown = \is_array($entry) ? array_diff(array_keys($entry), ['host', 'subdomains']) : [];
        if ([] !== $unknown) {
            throw new \InvalidArgumentException(\sprintf('Unrecognized option "%s" for an allowed host, %s', implode('", "', $unknown), $usage));
        }
        if (!\is_array($entry) || !\is_scalar($entry['host'] ?? null)) {
            throw new \InvalidArgumentException('An allowed host needs a host name, '.$usage);
        }

        $host = (string) $entry['host'];
        $subdomains = $entry['subdomains'] ?? true;
        if (!\is_bool($subdomains)) {
            throw new \InvalidArgumentException(\sprintf('The "subdomains" option of the allowed host "%s" must be a boolean, got %s.', $host, \gettype($subdomains)));
        }

        return ['host' => $host, 'subdomains' => $subdomains];
    }

    /**
     * The regular expression matching the allowed hosts, and the subdomains of those that allow them.
     *
     * @param list<array{host: string, subdomains: bool}> $hosts
     */
    public static function toPattern(array $hosts): string
    {
        $subdomains = [];
        $exact = [];
        foreach ($hosts as $allowed) {
            $host = preg_quote(ltrim($allowed['host'], '.'));
            if ($allowed['subdomains']) {
                $subdomains[] = '.*\.'.$host;
            }
            $exact[] = $host;
        }

        return '(?:'.implode('|', array_merge($subdomains, $exact)).')';
    }
}
