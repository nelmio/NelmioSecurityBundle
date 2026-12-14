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

use Symfony\Component\HttpFoundation\Request;

final class DirectiveSet
{
    /** @internal */
    public const TYPE_SRC_LIST_NOFB = 'source-list-no-fallback';
    /** @internal */
    public const TYPE_ANCESTOR_SRC_LIST = 'ancestor-source-list';
    /** @internal */
    public const TYPE_URI_REFERENCE = 'uri-reference';
    /** @internal */
    public const TYPE_NO_VALUE = 'no-value';
    /** @internal */
    public const TYPE_SRC_LIST = 'source-list';
    /** @internal */
    public const TYPE_REPORTING_GROUP = 'reporting-group';
    /** @internal */
    public const TYPE_SANDBOX = 'sandbox';
    /** @internal */
    public const TYPE_TOKEN_LIST = 'token-list';

    /**
     * @var array<string, string>
     */
    private static array $directiveNames = [
        'default-src' => self::TYPE_SRC_LIST,
        'base-uri' => self::TYPE_SRC_LIST_NOFB,
        'child-src' => self::TYPE_SRC_LIST,
        'connect-src' => self::TYPE_SRC_LIST,
        'font-src' => self::TYPE_SRC_LIST,
        'form-action' => self::TYPE_SRC_LIST_NOFB,
        'frame-ancestors' => self::TYPE_ANCESTOR_SRC_LIST,
        'frame-src' => self::TYPE_SRC_LIST,
        'img-src' => self::TYPE_SRC_LIST,
        'manifest-src' => self::TYPE_SRC_LIST,
        'media-src' => self::TYPE_SRC_LIST,
        'object-src' => self::TYPE_SRC_LIST,
        'sandbox' => self::TYPE_SANDBOX,
        'script-src' => self::TYPE_SRC_LIST,
        'script-src-attr' => self::TYPE_SRC_LIST,
        'script-src-elem' => self::TYPE_SRC_LIST,
        'style-src' => self::TYPE_SRC_LIST,
        'style-src-attr' => self::TYPE_SRC_LIST,
        'style-src-elem' => self::TYPE_SRC_LIST,
        'upgrade-insecure-requests' => self::TYPE_NO_VALUE,
        'report-uri' => self::TYPE_URI_REFERENCE,
        'worker-src' => self::TYPE_SRC_LIST,
        'report-to' => self::TYPE_REPORTING_GROUP,
        'require-trusted-types-for' => self::TYPE_TOKEN_LIST,
        'trusted-types' => self::TYPE_TOKEN_LIST,
        'fenced-frame-src' => self::TYPE_SRC_LIST,
        'webrtc' => self::TYPE_TOKEN_LIST,
    ];

    /**
     * Fallback chain of the fetch directives, as defined by CSP Level 3.
     * A directive whose value is identical to the one it falls back to can be omitted.
     *
     * @see https://www.w3.org/TR/CSP3/#directive-fallback-list
     *
     * @var array<string, list<string>>
     */
    private static array $fallbacks = [
        'script-src-elem' => ['script-src'],
        'script-src-attr' => ['script-src'],
        'style-src-elem' => ['style-src'],
        'style-src-attr' => ['style-src'],
        'frame-src' => ['child-src'],
        'worker-src' => ['child-src', 'script-src'],
        // as the Fenced Frame specification defines it
        'fenced-frame-src' => ['frame-src', 'child-src'],
    ];

    /**
     * Directives receiving the nonces and hashes computed for their parent directive.
     *
     * A more specific directive takes precedence over its parent, so the signatures
     * must be repeated there otherwise inline content would be blocked.
     * Nonces do not apply to `-attr` directives, they are deliberately excluded.
     *
     * @var array<string, string>
     */
    private static array $signatureTargets = [
        'script-src-elem' => 'script-src',
        'style-src-elem' => 'style-src',
    ];

    /**
     * @var array<string, string|true>
     */
    private array $directiveValues = [];
    private bool $level1Fallback = true;

    public function setLevel1Fallback(bool $bool): void
    {
        $this->level1Fallback = $bool;
    }

    /**
     * Whether the policy holds no directive, in which case no header is sent.
     *
     * @internal
     */
    public function isEmpty(): bool
    {
        return [] === $this->directiveValues;
    }

    /**
     * Adds sources to a directive, starting from the value the browser applies to it: when the
     * directive is not set, from the directive it falls back to. Adding a source never restricts
     * the policy: when neither the directive nor those it falls back to are set, the browser
     * already allows any source, and nothing is changed. 'none' is dropped, since it means
     * nothing next to other sources.
     *
     * @internal
     *
     * @param list<string> $sources source expressions, keywords quoted
     *
     * @return bool whether the directive was changed
     */
    public function addSources(string $name, array $sources): bool
    {
        $this->checkDirectiveName($name);

        // Only the fetch directives fall back to others
        $value = $this->directiveValues[$name] ?? (self::TYPE_SRC_LIST === self::$directiveNames[$name] ? $this->findFallback($name) : null);
        if (null === $value) {
            return false;
        }

        // A directive sent without a value allows nothing
        $current = [];
        if (true !== $value) {
            $current = preg_split('/\s+/', trim($value), -1, \PREG_SPLIT_NO_EMPTY);
            $current = false === $current ? [] : $current;
        }
        $current = array_values(array_filter($current, static fn (string $source): bool => "'none'" !== strtolower($source)));

        foreach ($sources as $source) {
            if (!\in_array($source, $current, true)) {
                $current[] = $source;
            }
        }

        $this->directiveValues[$name] = implode(' ', $current);

        return true;
    }

    /**
     * @return string|true
     */
    public function getDirective(string $name)
    {
        $this->checkDirectiveName($name);

        if (\array_key_exists($name, $this->directiveValues)) {
            return $this->directiveValues[$name];
        }

        return '';
    }

    /**
     * @param string|true $value
     */
    public function setDirective(string $name, $value): void
    {
        $this->checkDirectiveName($name);

        $this->doSetDirective($name, $value);
    }

    /**
     * Tells whether a directive value holds a character that ends it: ";" starts another directive,
     * "," another policy, and a line break cannot be sent in a header.
     *
     * @internal
     */
    public static function containsSeparator(string $value): bool
    {
        return \strlen($value) !== strcspn($value, ";,\r\n");
    }

    /**
     * @param array<string, string|true> $directives
     */
    public function setDirectives(array $directives): void
    {
        foreach ($directives as $name => $value) {
            $this->setDirective($name, $value);
        }
    }

    /**
     * @param array<string, list<string>>|null $signatures
     */
    public function buildHeaderValue(Request $request, ?array $signatures = null): string
    {
        $policy = [];

        $signatures = $this->normalizeSignatures($signatures);

        foreach ($this->directiveValues as $name => $value) {
            if (true === $value) {
                $policy[] = $name;
            } elseif (isset($signatures[$name])) {
                // since a hash / nonce is used (CSP level2)
                // In case the browsers support CSP level 2, it would discard the 'unsafe-inline' directive
                // let's ensure that it's backward compatible with CSP level 1 (all browsers are not compatible)
                // this is the recommended way to deal with this.
                if (!str_contains($value, '\'unsafe-inline\'') && $this->level1Fallback) {
                    $policy[] = $name.' '.$value.' \'unsafe-inline\' '.$signatures[$name];
                } else {
                    $policy[] = $name.' '.$value.' '.$signatures[$name];
                }
            } elseif ($this->canNotBeFallbackedByDefault($name, $value)) {
                $policy[] = $name.' '.$value;
            }
        }

        if (null !== $signatures && [] !== $signatures) {
            $defaultSrc = $this->getDirective('default-src');
            $isDefaultSrcSet = '' !== $defaultSrc && true !== $defaultSrc;

            if ($isDefaultSrcSet && !str_contains($defaultSrc, '\'unsafe-inline\'')) {
                $unsafeInline = $this->level1Fallback ? ' \'unsafe-inline\'' : '';

                if (!isset($this->directiveValues['script-src']) && isset($signatures['script-src'])) {
                    $policy[] = 'script-src '.$defaultSrc.$unsafeInline.' '.$signatures['script-src'];
                }

                if (!isset($this->directiveValues['style-src']) && isset($signatures['style-src'])) {
                    $policy[] = 'style-src '.$defaultSrc.$unsafeInline.' '.$signatures['style-src'];
                }
            }
        }

        return implode('; ', $policy);
    }

    /**
     * @phpstan-param array{
     *     enforce?: array<string, mixed>,
     *     report?: array<string, mixed>,
     * } $config
     * @phpstan-param 'enforce'|'report' $kind
     */
    public static function fromConfig(array $config, string $kind): self
    {
        $directiveSet = new self();
        // a policy left out of the configuration keeps the default fallback for the directives added at runtime
        $directiveSet->setLevel1Fallback(isset($config[$kind]) ? $config[$kind]['level1_fallback'] : true);

        if (!\array_key_exists($kind, $config)) {
            return $directiveSet;
        }

        $parser = new ContentSecurityPolicyParser();
        foreach (self::getNames() as $name => $type) {
            if (!\array_key_exists($name, $config[$kind])) {
                continue;
            }

            $value = $config[$kind][$name];
            if (self::TYPE_SANDBOX === $type && false === $value) {
                continue;
            }

            $directiveSet->doSetDirective($name, $parser->parseSourceList($value, $name));
        }

        return $directiveSet;
    }

    /**
     * @return array<string, string>
     */
    public static function getNames(): array
    {
        return self::$directiveNames;
    }

    /**
     * @param string|true $value
     */
    private function doSetDirective(string $name, $value): void
    {
        if (self::TYPE_NO_VALUE === self::$directiveNames[$name]) {
            if (true === $value) {
                $this->directiveValues[$name] = true;
            } else {
                unset($this->directiveValues[$name]);
            }
        } elseif (true === $value) {
            if (self::TYPE_SANDBOX !== self::$directiveNames[$name]) {
                throw new \InvalidArgumentException(\sprintf('The CSP directive "%s" requires a value.', $name));
            }
            $this->directiveValues[$name] = true;
        } elseif ('' !== $value) {
            if (self::containsSeparator($value)) {
                throw new \InvalidArgumentException(\sprintf('The value of the CSP directive "%s" must not hold a ";", a "," or a line break: ";" starts another directive and "," another policy.', $name));
            }
            $this->directiveValues[$name] = $value;
        } else {
            unset($this->directiveValues[$name]);
        }
    }

    private function checkDirectiveName(string $name): void
    {
        if (!\array_key_exists($name, self::$directiveNames)) {
            throw new \InvalidArgumentException('Unknown CSP directive name: '.$name);
        }
    }

    private function canNotBeFallbackedByDefault(string $name, string $value): bool
    {
        if ('default-src' === $name) {
            return true;
        }

        // Only source-list can be fallbacked by default
        if (self::TYPE_SRC_LIST !== self::$directiveNames[$name]) {
            return true;
        }

        // let's fallback if directives are strictly equals
        return $value !== $this->getFallbackValue($name);
    }

    /**
     * Returns the value of the nearest configured directive in the fallback chain,
     * ending with default-src.
     */
    private function getFallbackValue(string $name): string
    {
        $value = $this->findFallback($name);

        return null === $value || true === $value ? '' : $value;
    }

    /**
     * Returns the value of the nearest configured directive in the fallback chain, ending with
     * default-src, or null when none is set.
     *
     * @return string|true|null
     */
    private function findFallback(string $name)
    {
        $chain = self::$fallbacks[$name] ?? [];
        $chain[] = 'default-src';

        foreach ($chain as $fallback) {
            if (isset($this->directiveValues[$fallback])) {
                return $this->directiveValues[$fallback];
            }
        }

        return null;
    }

    /**
     * @param array<string, list<string>>|null $signatures
     *
     * @return array<string, string>|null
     */
    private function normalizeSignatures(?array $signatures): ?array
    {
        if (null === $signatures) {
            return null;
        }

        foreach (self::$signatureTargets as $target => $source) {
            if (isset($signatures[$source]) && isset($this->directiveValues[$target])) {
                $signatures[$target] = array_merge($signatures[$target] ?? [], $signatures[$source]);
            }
        }

        $normalizedSignatures = [];
        foreach ($signatures as $directive => $values) {
            $normalizedSignatures[$directive] = implode(
                ' ',
                array_map(static function (string $value): string {
                    return \sprintf('\'%s\'', $value);
                }, array_values(array_unique($values)))
            );
        }

        return $normalizedSignatures;
    }
}
