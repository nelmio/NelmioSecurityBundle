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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy;

final class ContentSecurityPolicyParser
{
    /**
     * @var list<string>
     */
    private array $keywords = [
        'self',
        'unsafe-inline',
        'unsafe-eval',
        'wasm-unsafe-eval',
        'trusted-types-eval',
        'strict-dynamic',
        'unsafe-hashes',
        'report-sample',
        'unsafe-allow-redirects',
        'none',
        'inline-speculation-rules',
        'allow-duplicates',
    ];

    /**
     * Directives whose values are keywords only (e.g. `webrtc 'allow'`),
     * they are always quoted whatever their value.
     *
     * @var list<string>
     */
    private array $keywordOnlyDirectives = [
        'require-trusted-types-for',
        'webrtc',
    ];

    /**
     * @param list<string>|true $sourceList
     *
     * @return string|true
     */
    public function parseSourceList($sourceList, ?string $directive = null)
    {
        if (!\is_array($sourceList)) {
            return $sourceList;
        }

        if (\in_array('unsafe-allow-redirects', $sourceList, true)) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The "unsafe-allow-redirects" CSP keyword is deprecated and will not be quoted anymore in 4.0: it belonged to the "navigate-to" directive, which was removed from the Content Security Policy specification.');
        }

        $sourceList = $this->quoteKeywords($sourceList, $directive);

        return implode(' ', $sourceList);
    }

    /**
     * @param list<string> $sourceList
     *
     * @return list<string>
     */
    private function quoteKeywords(array $sourceList, ?string $directive): array
    {
        if (null !== $directive && \in_array($directive, $this->keywordOnlyDirectives, true)) {
            return array_map(
                static function (string $source): string {
                    return str_starts_with($source, "'") ? $source : \sprintf("'%s'", $source);
                },
                $sourceList
            );
        }

        $keywords = $this->keywords;

        return array_map(
            static function (string $source) use ($keywords) {
                if (\in_array($source, $keywords, true)) {
                    return \sprintf("'%s'", $source);
                }

                return $source;
            },
            $sourceList
        );
    }
}
