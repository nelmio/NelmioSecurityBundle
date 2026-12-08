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

namespace Nelmio\SecurityBundle\DependencyInjection;

use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\PermissionsPolicy\Mapping;
use Psr\Log\LogLevel;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\ScalarNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;

/**
 * Shape of the processed configuration, as the tree below builds it.
 *
 * @phpstan-type CspDirectivesConfig array{
 *     level1_fallback: bool,
 *     browser_adaptive: array{enabled: bool, parser: string},
 *     ...
 * }
 * @phpstan-type NelmioSecurityConfig array{
 *     signed_cookie?: array{names: list<string>, secret: string, hash_algo: string, legacy_hash_algo: string|null, separator: string},
 *     clickjacking?: array{hosts: list<string>, paths: array<string, array{header: string}>, content_types: list<string>},
 *     external_redirects?: array{abort: bool, override: string|null, forward_as: string|null, log: bool, allow_list: list<array{host: string, subdomains: bool}>},
 *     flexible_ssl: array{enabled: bool, cookie_name: string, unsecured_logout: bool},
 *     forced_ssl: array{enabled: bool, hsts_max_age: int|null, hsts_subdomains: bool, hsts_preload: bool, allow_list: list<string>, hosts: list<string>, redirect_status_code: int},
 *     content_type?: array{nosniff: bool},
 *     xss_protection?: array{enabled: bool, mode_block: bool, report_uri: string|null},
 *     csp: array{
 *         enabled: bool,
 *         request_matcher: string|null,
 *         hosts: list<string>,
 *         content_types: list<string>,
 *         report_endpoint: array{
 *             log_channel: string|null,
 *             log_formatter: string,
 *             log_level: string,
 *             filters: array{domains: bool, schemes: bool, browser_bugs: bool, injected_scripts: bool},
 *             dismiss: array<string, list<string>>,
 *             known_fields_only: bool,
 *         },
 *         compat_headers: bool,
 *         report_logger_service: string,
 *         hash: array{algorithm: string},
 *         nonce: array{shared: bool, request_headers: array{script: string|null, style: string|null}},
 *         report?: CspDirectivesConfig,
 *         enforce?: CspDirectivesConfig,
 *     },
 *     referrer_policy: array{enabled: bool, policies: list<string>},
 *     permissions_policy: array{enabled: bool, policies?: array<string, list<string>|string|null>},
 *     cross_origin_isolation: array{
 *         enabled: bool,
 *         paths: array<string, array{coep?: string, coop?: string, corp?: string, report_only: bool, report_to: string|null}>,
 *     },
 *     reporting_endpoints: array<string, string>,
 * }
 */
final class Configuration implements ConfigurationInterface
{
    /**
     * @var list<string>
     */
    private array $referrerPolicies = [
        'no-referrer',
        'no-referrer-when-downgrade',
        'same-origin',
        'origin',
        'strict-origin',
        'origin-when-cross-origin',
        'strict-origin-when-cross-origin',
        'unsafe-url',
        '',
    ];

    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder('nelmio_security', 'array');
        $rootNode = $treeBuilder->getRootNode();

        $rootNode
            ->validate()
                ->ifTrue(static function (array $v): bool {
                    $forcedSsl = $v['forced_ssl'] ?? null;
                    $flexibleSsl = $v['flexible_ssl'] ?? null;

                    return \is_array($forcedSsl) && true === ($forcedSsl['enabled'] ?? null)
                        && \is_array($flexibleSsl) && true === ($flexibleSsl['enabled'] ?? null);
                })
                ->thenInvalid('"forced_ssl" and "flexible_ssl" can not be used together')
            ->end()
            ->validate()
                ->always(static function (array $v): array {
                    /** @var NelmioSecurityConfig $config validated and normalized by the tree below */
                    $config = $v;

                    return self::resolveReportingEndpoints($config);
                })
            ->end()
            ->children()
                ->append($this->getSignedCookiesNode())

                ->append($this->getClickjackingNode())

                ->append($this->getExternalRedirectsNode())

                ->append($this->getFlexibleSslNode())

                ->append($this->getForcedSslNode())

                ->append($this->getContentTypeNode())

                ->append($this->getXssProtectionNode())

                ->append($this->addCspNode())

                ->append($this->addReferrerPolicyNode())

                ->append($this->addPermissionsPolicyNode())

                ->append($this->addCrossOriginIsolationNodes())

                ->append($this->addReportingEndpointsNode())
            ->end()
        ->end();

        return $treeBuilder;
    }

    private function addCspNode(): ArrayNodeDefinition
    {
        $builder = new TreeBuilder('csp');
        $node = $builder->getRootNode();

        $node
            ->canBeDisabled()
            // CSP is enabled by default to ensure BC
            ->children()
                ->scalarNode('request_matcher')->defaultNull()->end()
                ->arrayNode('hosts')->scalarPrototype()->end()->defaultValue([])->end()
                ->arrayNode('content_types')->scalarPrototype()->end()->defaultValue([])->end()
                ->arrayNode('report_endpoint')
                    ->addDefaultsIfNotSet()
                    ->beforeNormalization()
                        // 4.0 refuses false: leaving the option out keeps the reports as sent until then
                        ->ifTrue(static function ($v): bool {
                            return \is_array($v) && \array_key_exists('known_fields_only', $v) && false === $v['known_fields_only'];
                        })
                        ->then(static function (array $v): array {
                            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Setting the "nelmio_security.csp.report_endpoint.known_fields_only" option to false is deprecated and will not be accepted anymore in 4.0, where a report always keeps only the fields the specification defines: remove the option, which keeps the reports as sent until 4.0, or set it to true.');

                            return $v;
                        })
                    ->end()
                    ->children()
                        ->scalarNode('log_channel')
                            ->defaultValue(null)
                        ->end()
                        ->scalarNode('log_formatter')
                            ->defaultValue('nelmio_security.csp_report.log_formatter')
                            ->treatNullLike('nelmio_security.csp_report.log_formatter')
                        ->end()
                        ->enumNode('log_level')
                            ->values([
                                LogLevel::ALERT,
                                LogLevel::CRITICAL,
                                LogLevel::DEBUG,
                                LogLevel::EMERGENCY,
                                LogLevel::ERROR,
                                LogLevel::INFO,
                                LogLevel::NOTICE,
                                LogLevel::WARNING,
                            ])
                            ->defaultValue(LogLevel::NOTICE)
                        ->end()
                        ->arrayNode('filters')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->booleanNode('domains')->defaultTrue()->end()
                                ->booleanNode('schemes')->defaultTrue()->end()
                                ->booleanNode('browser_bugs')->defaultTrue()->end()
                                ->booleanNode('injected_scripts')->defaultTrue()->end()
                            ->end()
                        ->end()
                        ->booleanNode('known_fields_only')
                            ->info('Whether a report only keeps the fields the specification defines, with their expected type, and values of at most 8192 bytes, as it always does in 4.0')
                            ->defaultFalse()
                        ->end()
                        ->arrayNode('dismiss')
                            ->normalizeKeys(false)
                            ->arrayPrototype()
                                ->beforeNormalization()
                                ->always(static function ($v): array {
                                    if (!\is_array($v)) {
                                        return [$v];
                                    }

                                    return $v;
                                })
                                ->end()
                                ->enumPrototype()
                                    ->values(array_merge(array_keys(DirectiveSet::getNames()), ['*']))
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->booleanNode('compat_headers')
                    ->defaultValue(true)
                    ->setDeprecated('nelmio/security-bundle', '3.10.0', 'The "%path%.%node%" option is deprecated and will be removed in 4.0, which will no longer send the "X-Content-Security-Policy" header: only Internet Explorer 10 and 11, and Firefox before version 23, read it.')
                ->end()
                ->scalarNode('report_logger_service')->defaultValue('logger')->treatNullLike('logger')->end()
                ->arrayNode('hash')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->enumNode('algorithm')
                            ->info('The algorithm to use for hashes')
                            ->values(['sha256', 'sha384', 'sha512'])
                            ->defaultValue('sha256')
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('nonce')
                    ->addDefaultsIfNotSet()
                    ->beforeNormalization()
                        // 4.0 refuses true: leaving the option out keeps the shared nonce until then
                        ->ifTrue(static function ($v): bool {
                            return \is_array($v) && \array_key_exists('shared', $v) && true === $v['shared'];
                        })
                        ->then(static function (array $v): array {
                            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Setting the "nelmio_security.csp.nonce.shared" option to true is deprecated and will not be accepted anymore in 4.0, where scripts and styles always get distinct nonces: remove the option, which keeps the shared nonce until 4.0, or set it to false.');

                            return $v;
                        })
                    ->end()
                    ->validate()
                        ->ifTrue(static function (array $v): bool {
                            $headers = $v['request_headers'] ?? [];

                            return true === ($v['shared'] ?? true) && \is_array($headers) && (null !== ($headers['script'] ?? null) || null !== ($headers['style'] ?? null));
                        })
                        ->thenInvalid('The nonce request headers need distinct nonces for scripts and styles: set "shared" to false.')
                    ->end()
                    ->children()
                        ->booleanNode('shared')
                            ->info('Whether scripts and styles share a single nonce, as before 3.10. Set it to false to give them distinct nonces, as 4.0 always does')
                            ->defaultTrue()
                        ->end()
                        ->arrayNode('request_headers')
                            ->info('The request headers a page sends its nonces back in, to have the response reuse them, as Turbo needs')
                            ->addDefaultsIfNotSet()
                            ->validate()
                                ->ifTrue(static function (array $v): bool {
                                    return \is_string($v['script']) && \is_string($v['style']) && 0 === strcasecmp($v['script'], $v['style']);
                                })
                                ->thenInvalid('Scripts and styles have distinct nonces: give them two distinct request headers.')
                            ->end()
                            ->children()
                                ->append($this->addNonceRequestHeaderNode('script', 'X-CSP-Script-Nonce'))
                                ->append($this->addNonceRequestHeaderNode('style', 'X-CSP-Style-Nonce'))
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->append($this->addReportOrEnforceNode('report'))
                ->append($this->addReportOrEnforceNode('enforce'))
            ->end();

        return $node;
    }

    private function addNonceRequestHeaderNode(string $usage, string $example): ScalarNodeDefinition
    {
        $node = new ScalarNodeDefinition($usage);
        $node
            ->info(\sprintf('The request header carrying the %s nonce of the page, e.g. %s', $usage, $example))
            ->defaultNull()
            ->validate()
                ->ifTrue(static function ($v): bool {
                    return !\is_string($v) || 1 !== preg_match('#^[!\#$%&\'*+.^_`|~0-9A-Za-z-]+$#D', $v);
                })
                ->thenInvalid('%s is not a valid HTTP header name.')
            ->end();

        return $node;
    }

    private function addReportOrEnforceNode(string $reportOrEnforce): ArrayNodeDefinition
    {
        $builder = new TreeBuilder($reportOrEnforce);
        $node = $builder->getRootNode();

        $children = $node->children();
        // Symfony should not normalize dashes to underlines, e.g. img-src to img_src
        $node->normalizeKeys(false);

        $children
            ->booleanNode('level1_fallback')
                ->info('Provides CSP Level 1 fallback when using hash or nonce (CSP level 2) by adding \'unsafe-inline\' source. See https://www.w3.org/TR/CSP2/#directive-script-src and https://www.w3.org/TR/CSP2/#directive-style-src')
                ->defaultValue(true)
            ->end();

        $children
            ->arrayNode('browser_adaptive')
                ->setDeprecated('nelmio/security-bundle', '3.10.0', 'The "%path%.%node%" option is deprecated and will be removed in 4.0: browsers ignore the CSP directives they do not support.')
                ->canBeEnabled()
                ->info('Do not send directives that browser do not support')
                ->addDefaultsIfNotSet()
                ->children()
                    ->scalarNode('parser')
                        ->defaultValue('nelmio_security.ua_parser.ua_php')
                    ->end()
                ->end()
            ->end();

        $deprecatedDirectives = DirectiveSet::getDeprecatedNames();

        foreach (DirectiveSet::getNames() as $name => $type) {
            if (DirectiveSet::TYPE_NO_VALUE === $type) {
                $directiveNode = $children->booleanNode($name);
                $directiveNode->defaultFalse();

                if (isset($deprecatedDirectives[$name])) {
                    $directiveNode->setDeprecated('nelmio/security-bundle', '3.10.0', \sprintf('The "%%path%%.%%node%%" option is deprecated and will be removed in 4.0: %s.', $deprecatedDirectives[$name]));
                }
            } elseif (DirectiveSet::TYPE_SANDBOX === $type) {
                // `sandbox: true` applies the sandbox without any allow-* token, a list of tokens relaxes it
                $children
                    ->variableNode($name)
                        ->info('Either a boolean, or a list of sandbox tokens (e.g. allow-scripts, allow-forms)')
                        ->defaultFalse()
                        ->validate()
                            ->ifTrue(static function ($v): bool {
                                if (\is_bool($v)) {
                                    return false;
                                }
                                if (!\is_array($v)) {
                                    return true;
                                }
                                foreach ($v as $token) {
                                    if (!\is_string($token)) {
                                        return true;
                                    }
                                }

                                return false;
                            })
                            ->thenInvalid('The "sandbox" directive must be a boolean or a list of sandbox tokens, got %s')
                        ->end()
                        ->validate()
                            ->always(static function ($v) {
                                foreach (\is_array($v) ? $v : [] as $token) {
                                    // New tokens appear over time: only their form is checked
                                    if (\is_string($token) && 1 !== preg_match('/^allow-[a-z]+(-[a-z]+)*$/D', $token)) {
                                        throw new \InvalidArgumentException(\sprintf('Invalid sandbox token "%s": a token is unquoted and starts with "allow-", e.g. "allow-scripts".', $token));
                                    }
                                }

                                return $v;
                            })
                        ->end()
                    ->end();
            } elseif (DirectiveSet::TYPE_TOKEN_LIST === $type) {
                $children
                    ->arrayNode($name)
                        ->scalarPrototype()->end()
                        ->validate()
                            ->always(static function (array $values) use ($name): array {
                                self::assertValidTokenList($name, $values);

                                return $values;
                            })
                        ->end()
                    ->end();
            } elseif ('report-uri' === $name) {
                $children
                    ->arrayNode($name)
                        ->scalarPrototype()->end()
                        ->beforeNormalization()
                            ->ifString()
                            ->then(static function (string $value): array { return [$value]; })
                        ->end()
                        ->validate()
                            ->always(static function (array $values) use ($reportOrEnforce, $name): array {
                                self::reportDirectiveSeparators($reportOrEnforce, $name, $values);

                                return $values;
                            })
                        ->end()
                    ->end();
            } elseif (\in_array($type, [DirectiveSet::TYPE_URI_REFERENCE, DirectiveSet::TYPE_REPORTING_GROUP], true)) {
                $children->scalarNode($name)
                    ->validate()
                        // Up to 3.9, true sent the directive without a value
                        ->ifTrue(static function ($v): bool {
                            return true === $v;
                        })
                        ->then(static function ($v) use ($reportOrEnforce, $name) {
                            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Setting the "nelmio_security.csp.%s.%s" option to true, which sends the directive without a value, is deprecated and will not be accepted anymore in 4.0: set it to the name of a reporting endpoint.', $reportOrEnforce, $name);

                            return $v;
                        })
                    ->end()
                    ->validate()
                        ->always(static function ($v) use ($reportOrEnforce, $name) {
                            self::reportDirectiveSeparators($reportOrEnforce, $name, [$v]);

                            return $v;
                        })
                    ->end()
                    ->end();
            } else {
                $directiveNode = $children->arrayNode($name);
                $directiveNode->scalarPrototype()->end();
                $directiveNode
                    ->validate()
                        ->always(static function (array $values) use ($reportOrEnforce, $name): array {
                            self::reportDirectiveSeparators($reportOrEnforce, $name, $values);

                            return $values;
                        })
                    ->end();

                if (isset($deprecatedDirectives[$name])) {
                    $directiveNode->setDeprecated('nelmio/security-bundle', '3.10.0', \sprintf('The "%%path%%.%%node%%" option is deprecated and will be removed in 4.0: %s.', $deprecatedDirectives[$name]));
                }
            }
        }

        return $children->end();
    }

    /**
     * Reports the values that hold a ";", a "," or a line break: up to 3.10 they are sent as they are,
     * and what follows the separator is read as another directive or another policy.
     *
     * @param array<mixed> $values
     */
    private static function reportDirectiveSeparators(string $reportOrEnforce, string $directive, array $values): void
    {
        foreach ($values as $value) {
            if (\is_string($value) && DirectiveSet::containsSeparator($value)) {
                trigger_deprecation('nelmio/security-bundle', '3.10.0', 'A ";", a "," or a line break in a value of the "nelmio_security.csp.%s.%s" option is deprecated and will not be accepted anymore in 4.0: ";" starts another directive and "," another policy. Set each directive on its own, and percent-encode these characters in a URL.', $reportOrEnforce, $directive);

                return;
            }
        }
    }

    /**
     * Checks the values of the directives that take a closed list of keywords:
     * browsers do not report an invalid value, they ignore it or the whole directive.
     *
     * @param array<mixed> $values
     */
    private static function assertValidTokenList(string $directive, array $values): void
    {
        if ([] === $values) {
            return;
        }

        // The keywords are quoted automatically: they are accepted with or without quotes
        $tokens = [];
        foreach ($values as $value) {
            if (!\is_string($value)) {
                throw new \InvalidArgumentException(\sprintf('The values of the "%s" directive must be strings, got %s.', $directive, \gettype($value)));
            }

            $tokens[] = 1 === preg_match("/^'(.*)'$/D", $value, $matches) ? $matches[1] : $value;
        }

        switch ($directive) {
            case 'require-trusted-types-for':
                if (['script'] !== array_values(array_unique($tokens))) {
                    throw new \InvalidArgumentException(\sprintf('Invalid value "%s" for the "require-trusted-types-for" directive: its only valid value is "script".', implode(' ', $values)));
                }

                return;
            case 'webrtc':
                if (1 !== \count($tokens) || !\in_array($tokens[0], ['allow', 'block'], true)) {
                    throw new \InvalidArgumentException(\sprintf('Invalid value "%s" for the "webrtc" directive: it takes a single value, either "allow" or "block".', implode(' ', $values)));
                }

                return;
            case 'trusted-types':
                foreach ($values as $value) {
                    // Policy names are never quoted, only the two keywords are
                    if (\in_array($value, ['*', 'none', "'none'", 'allow-duplicates', "'allow-duplicates'"], true)) {
                        continue;
                    }

                    if (1 !== preg_match('/^[A-Za-z0-9\-#=_\/@.%]+$/D', $value)) {
                        throw new \InvalidArgumentException(\sprintf('Invalid value "%s" for the "trusted-types" directive: a policy name only holds letters, digits and "-#=_/@.%%", the other valid values are "*", "none" and "allow-duplicates".', $value));
                    }
                }

                return;
        }
    }

    private function addReferrerPolicyNode(): ArrayNodeDefinition
    {
        $builder = new TreeBuilder('referrer_policy');
        $node = $builder->getRootNode();

        $node
            ->canBeEnabled()
            ->children()
                ->arrayNode('policies')
                    ->scalarPrototype()->end()
                    ->defaultValue(['no-referrer', 'no-referrer-when-downgrade'])
                    ->beforeNormalization()
                        ->ifString()
                        ->then(static function (string $value): array { return [$value]; })
                    ->end()
                    ->validate()
                        ->always(function (array $values): array {
                            foreach ($values as $policy) {
                                if (!\is_string($policy) || !\in_array($policy, $this->referrerPolicies, true)) {
                                    throw new \InvalidArgumentException(\sprintf('Unknown referrer policy "%s". Possible referrer policies are "%s".', \is_scalar($policy) ? (string) $policy : \gettype($policy), implode('", "', $this->referrerPolicies)));
                                }
                            }

                            return $values;
                        })
                    ->end()
                ->end()
           ->end();

        return $node;
    }

    private function getSignedCookiesNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('signed_cookie');
        $node
            ->fixXmlConfig('name')
            ->children()
                ->arrayNode('names')
                    ->scalarPrototype()->end()
                    ->defaultValue(['*'])
                ->end()
                ->scalarNode('secret')->defaultValue('%kernel.secret%')->end()
                ->scalarNode('hash_algo')->defaultValue('sha256')->treatNullLike('sha256')->end()
                ->scalarNode('legacy_hash_algo')
                    ->defaultNull()
                    ->info('Fallback algorithm to allow for frictionless hash algorithm upgrades. Use with caution and as a temporary measure as it allows for downgrade attacks.')
                ->end()
                ->scalarNode('separator')->defaultValue('.')->end()
            ->end();

        return $node;
    }

    private function getClickjackingNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('clickjacking');
        $node
            ->fixXmlConfig('path')
            ->children()
                ->arrayNode('hosts')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                ->end()
                ->arrayNode('paths')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('pattern')
                    ->arrayPrototype()
                        ->beforeNormalization()
                            ->always(static function ($v): array {
                                if (!\is_array($v)) {
                                    $v = ['header' => '' === $v ? 'DENY' : $v];
                                }
                                if (isset($v['header']) && \is_string($v['header'])) {
                                    $v['header'] = preg_replace_callback('{^(?:ALLOW|DENY|SAMEORIGIN|ALLOW-FROM)?}i', static function ($m) { return strtoupper($m[0]); }, $v['header']);
                                }

                                return $v;
                            })
                            ->end()
                        ->validate()
                            ->ifTrue(static function (array $v): bool {
                                if (!isset($v['header'])) {
                                    return false;
                                }

                                return !\is_string($v['header'])
                                    || (!\in_array($v['header'], ['DENY', 'SAMEORIGIN', 'ALLOW'], true) && 0 === preg_match('{^ALLOW-FROM \S+}', $v['header']));
                            })
                            ->thenInvalid('Possible header values are DENY, SAMEORIGIN, ALLOW and ALLOW-FROM [url], got: %s')
                        ->end()
                        ->validate()
                            // Up to 3.10, ALLOW-FROM is sent as configured, and browsers ignore the header
                            ->always(static function (array $v): array {
                                if (isset($v['header']) && \is_string($v['header']) && 0 === strpos($v['header'], 'ALLOW-FROM')) {
                                    trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The value %s of a "nelmio_security.clickjacking.paths" option is deprecated and will not be accepted anymore in 4.0: browsers ignore "ALLOW-FROM", so any site can display these pages in a frame. Use "ALLOW" there, and list the sites allowed to frame them in the "frame-ancestors" directive of the Content Security Policy.', json_encode($v['header'], \JSON_UNESCAPED_SLASHES | \JSON_PARTIAL_OUTPUT_ON_ERROR));
                                }

                                return $v;
                            })
                        ->end()
                        ->children()
                            ->scalarNode('header')->defaultValue('DENY')->end()
                        ->end()
                    ->end()
                    ->defaultValue(['^/.*' => ['header' => 'DENY']])
                ->end()
            ->arrayNode('content_types')->scalarPrototype()->end()->defaultValue([])->end()
            ->end();

        return $node;
    }

    private function getExternalRedirectsNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('external_redirects');
        $node
            ->validate()
                ->ifTrue(static function (array $v): bool {
                    return true === ($v['abort'] ?? null) && (bool) ($v['override'] ?? null);
                })
                ->thenInvalid('"abort" and "override" can not be combined')
            ->end()
            ->children()
                ->booleanNode('abort')->defaultFalse()->end()
                ->scalarNode('override')->defaultNull()->end()
                ->scalarNode('forward_as')->defaultNull()->end()
                ->booleanNode('log')->defaultFalse()->end()
                ->arrayNode('allow_list')
                    ->info('The hosts redirects may go to, with their subdomains unless "subdomains" is false: "example.org" or "example.org: {subdomains: false}"')
                    // A variable prototype keeps the allowList(array) method of the generated config builder
                    ->variablePrototype()
                        ->beforeNormalization()
                            ->always(static function ($entry) {
                                return self::expandAllowedRedirectHost($entry);
                            })
                        ->end()
                        ->validate()
                            ->always(static function ($entry): array {
                                return self::validateAllowedRedirectHost($entry);
                            })
                        ->end()
                    ->end()
                ->end()
            ->end();

        return $node;
    }

    /**
     * Turns "example.org" and "example.org: {subdomains: false}" into the "host" key and its options.
     *
     * @param mixed $entry
     *
     * @return mixed
     */
    private static function expandAllowedRedirectHost($entry)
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
     * @param mixed $entry
     *
     * @return array{host: string, subdomains: bool}
     */
    private static function validateAllowedRedirectHost($entry): array
    {
        $usage = 'write it "example.org" or "example.org: {subdomains: false}".';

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

    private function getXssProtectionNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('xss_protection');
        $node->setDeprecated('nelmio/security-bundle', '3.4.0', 'The "%node%" option is deprecated, use Content Security Policy without allowing "unsafe-inline" scripts instead.');
        $node
            ->children()
                ->booleanNode('enabled')->defaultFalse()->end()
                ->booleanNode('mode_block')->defaultFalse()->end()
                ->scalarNode('report_uri')->defaultNull()->end()
            ->end();

        return $node;
    }

    private function getContentTypeNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('content_type');
        $node
            ->children()
                ->booleanNode('nosniff')->defaultFalse()->end()
            ->end();

        return $node;
    }

    private function getForcedSslNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('forced_ssl');
        $node
            ->canBeEnabled()
            ->children()
                ->scalarNode('hsts_max_age')->defaultNull()->end()
                ->booleanNode('hsts_subdomains')->defaultFalse()->end()
                ->booleanNode('hsts_preload')->defaultFalse()->end()
                ->arrayNode('allow_list')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                ->end()
                ->arrayNode('hosts')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                ->end()
            ->scalarNode('redirect_status_code')->defaultValue(302)->end()
            ->end();

        return $node;
    }

    private function getFlexibleSslNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('flexible_ssl');
        $node
            ->canBeEnabled()
            ->children()
                ->scalarNode('cookie_name')->defaultValue('auth')->end()
                ->booleanNode('unsecured_logout')->defaultFalse()->end()
            ->end();

        return $node;
    }

    private function addReportingEndpointsNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('reporting_endpoints');

        $node
            ->info('Reporting API endpoints sent in the Reporting-Endpoints header, as "name: URL". The CSP "report-to" directive and the cross-origin isolation "report_to" option refer to them by name.')
            ->example(['csp-endpoint' => '/csp/report'])
            ->normalizeKeys(false)
            ->useAttributeAsKey('name')
            ->scalarPrototype()->end()
            ->validate()
                ->always(static function (array $endpoints): array {
                    foreach ($endpoints as $name => $url) {
                        // The name is the key of a structured field dictionary
                        if (1 !== preg_match('/^[a-z*][a-z0-9_\-.*]*$/D', (string) $name)) {
                            throw new \InvalidArgumentException(\sprintf('Invalid reporting endpoint name "%s": it must start with a lowercase letter or "*" and hold only lowercase letters, digits, "_", "-", "." or "*".', $name));
                        }

                        if (!\is_string($url) || 1 !== preg_match('/^[\x21-\x7E]+$/D', $url)) {
                            throw new \InvalidArgumentException(\sprintf('Invalid URL for the reporting endpoint "%s": it must be a non-empty string of printable ASCII characters, without space.', $name));
                        }
                    }

                    return $endpoints;
                })
            ->end();

        return $node;
    }

    /**
     * Checks that the endpoints the policies report to are declared, and gives the CSP
     * a report-uri fallback for the browsers that do not support the report-to directive.
     *
     * Nothing is checked when no endpoint is configured: the application may send
     * the Reporting-Endpoints header on its own.
     *
     * @param array<string, mixed> $config
     *
     * @phpstan-param array{
     *     reporting_endpoints?: array<string, string>,
     *     csp?: array{enforce?: array<string, mixed>, report?: array<string, mixed>},
     *     cross_origin_isolation?: array{paths?: array<string, array<string, mixed>>},
     *     ...
     * } $config
     *
     * @return array<string, mixed>
     */
    private static function resolveReportingEndpoints(array $config): array
    {
        $endpoints = $config['reporting_endpoints'] ?? [];

        if ([] === $endpoints) {
            return $config;
        }

        foreach (['enforce', 'report'] as $kind) {
            $name = $config['csp'][$kind]['report-to'] ?? null;

            if (null === $name) {
                continue;
            }

            $url = self::getReportingEndpointUrl($endpoints, $name, \sprintf('csp.%s.report-to', $kind));

            if ([] === ($config['csp'][$kind]['report-uri'] ?? [])) {
                $config['csp'][$kind]['report-uri'] = [$url];
            }
        }

        foreach ($config['cross_origin_isolation']['paths'] ?? [] as $pattern => $options) {
            if (isset($options['report_to'])) {
                self::getReportingEndpointUrl($endpoints, $options['report_to'], \sprintf('cross_origin_isolation.paths.%s.report_to', $pattern));
            }
        }

        return $config;
    }

    /**
     * @param array<string, string> $endpoints
     * @param mixed                 $name
     */
    private static function getReportingEndpointUrl(array $endpoints, $name, string $path): string
    {
        if (!\is_string($name) || !isset($endpoints[$name])) {
            throw new \InvalidArgumentException(\sprintf('The reporting endpoint "%s" set at "nelmio_security.%s" is not declared in "nelmio_security.reporting_endpoints". Declared endpoints: "%s".', \is_scalar($name) ? $name : \gettype($name), $path, implode('", "', array_keys($endpoints))));
        }

        return $endpoints[$name];
    }

    private function addCrossOriginIsolationNodes(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('cross_origin_isolation');
        $node
            ->canBeEnabled()
            ->fixXmlConfig('path')
            ->children()
                ->arrayNode('paths')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('pattern')
                    ->arrayPrototype()
                        ->children()
                            ->enumNode('coep')
                                ->values(['unsafe-none', 'require-corp', 'credentialless'])
                                ->info('Cross-Origin-Embedder-Policy (COEP) header value')
                            ->end()
                            ->enumNode('coop')
                                ->values(['unsafe-none', 'same-origin-allow-popups', 'same-origin', 'noopener-allow-popups'])
                                ->info('Cross-Origin-Opener-Policy (COOP) header value')
                            ->end()
                            ->enumNode('corp')
                                ->values(['same-site', 'same-origin', 'cross-origin'])
                                ->info('Cross-Origin-Resource-Policy (CORP) header value')
                            ->end()
                            ->booleanNode('report_only')
                                ->defaultFalse()
                                ->info('Use Report-Only headers instead of enforcing (applies to COEP and COOP only)')
                            ->end()
                            ->scalarNode('report_to')
                                ->defaultNull()
                                ->info('Reporting endpoint name for violations (requires Reporting API configuration, applies to COEP and COOP only)')
                                ->validate()
                                    // The name is sent between double quotes, as it is
                                    ->always(static function ($name) {
                                        if (null !== $name && (!\is_string($name) || 1 !== preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $name))) {
                                            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The value %s of a "nelmio_security.cross_origin_isolation.paths.*.report_to" option is deprecated and will not be accepted anymore in 4.0: the name of a reporting endpoint only holds printable ASCII characters, without space, quote or backslash.', json_encode($name, \JSON_UNESCAPED_SLASHES | \JSON_PARTIAL_OUTPUT_ON_ERROR));
                                        }

                                        return $name;
                                    })
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                    ->requiresAtLeastOneElement()
                ->end()
            ->end();

        return $node;
    }

    private function addPermissionsPolicyNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('permissions_policy');

        $node->canBeEnabled();
        $policiesNode = $node
            ->children()
                ->arrayNode('policies')
                    ->children();

        $deprecatedDirectives = Mapping::deprecated();

        foreach (Mapping::all() as $directive => $values) {
            $configKey = str_replace('-', '_', $directive);

            $policyNode = $policiesNode->variableNode($configKey);

            if (isset($deprecatedDirectives[$directive])) {
                $policyNode->setDeprecated('nelmio/security-bundle', '3.10.0', \sprintf('The "%%path%%.%%node%%" option is deprecated and will be removed in 4.0: %s.', $deprecatedDirectives[$directive]));
            }

            $policyNode
                ->defaultNull()
                ->validate()
                    ->ifTrue(static function ($values): bool {
                        if (null === $values || 'default' === $values || [] === $values) {
                            return false;
                        }

                        if (!\is_array($values)) {
                            return true;
                        }

                        foreach ($values as $value) {
                            if (\in_array($value, Mapping::ALLOWED_VALUES, true)) {
                                return false;
                            }

                            if (\is_string($value) && 0 !== preg_match('/^https?:\/\//', $value)) {
                                return false;
                            }
                        }

                        return true;
                    })
                    ->thenInvalid('Possible header values are *, self, src or a valid url starting with https:// got: %s')
                ->end()
                ->validate()
                    // Up to 3.10, a list is accepted as soon as one of its values is valid: the other ones are reported
                    ->always(static function ($values) use ($configKey) {
                        foreach (\is_array($values) ? $values : [] as $value) {
                            if (!self::isPermissionsPolicyAllowlistValue($value)) {
                                trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The value %s of the "nelmio_security.permissions_policy.policies.%s" option is deprecated and will not be accepted anymore in 4.0: each value of an allowlist must be "*", "self", "src" or an origin starting with "http://" or "https://", without space, quote or backslash.', json_encode($value, \JSON_UNESCAPED_SLASHES | \JSON_PARTIAL_OUTPUT_ON_ERROR), $configKey);
                            }
                        }

                        return $values;
                    })
                ->end();
        }

        return $policiesNode
            ->end()
            ->end()
            ->end();
    }

    /**
     * An origin is sent between double quotes: a space, a quote or a backslash would end it,
     * and what follows would be read as another value or another directive.
     *
     * @param mixed $value
     */
    private static function isPermissionsPolicyAllowlistValue($value): bool
    {
        if (\in_array($value, Mapping::ALLOWED_VALUES, true)) {
            return true;
        }

        return \is_string($value) && 1 === preg_match('#^https?://[^\s"\\\\]+$#D', $value);
    }
}
