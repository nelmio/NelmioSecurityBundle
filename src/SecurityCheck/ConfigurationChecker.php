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

namespace Nelmio\SecurityBundle\SecurityCheck;

/**
 * Reviews the configuration of the bundle against the baseline of security
 * headers every application should send.
 *
 * Only the configuration is read: a header set by the web server, a proxy or
 * a CDN is not visible here.
 *
 * @internal
 */
final class ConfigurationChecker
{
    /**
     * Every check, by identifier.
     */
    public const CHECKS = [
        'hsts.missing',
        'hsts.max_age',
        'hsts.subdomains',
        'hsts.preload',
        'nosniff.missing',
        'framing.missing',
        'framing.allow_from',
        'framing.unreachable_rule',
        'referrer_policy.missing',
        'referrer_policy.weak',
        'permissions_policy.missing',
        'permissions_policy.empty',
        'csp.missing',
        'csp.report_only',
        'csp.script_src',
        'csp.unsafe_eval',
        'csp.unsafe_inline',
        'csp.script_wildcard',
        'csp.object_src',
        'csp.base_uri',
        'csp.default_src',
        'corp.missing',
        'isolation.incomplete',
        'isolation.report_to',
        'isolation.unreachable_rule',
        'session_cookie.secure',
        'session_cookie.httponly',
        'session_cookie.samesite',
        'session_cookie.prefix',
        'session_cookie.signed',
        'external_redirects.missing',
        'external_redirects.log_only',
        'xss_protection.enabled',
    ];

    private const ONE_YEAR = 31536000;

    /**
     * Referrer policies sending the full URL to other origins.
     */
    private const LEAKING_REFERRER_POLICIES = ['unsafe-url', 'no-referrer-when-downgrade'];

    /**
     * Script sources any attacker can serve a script from.
     */
    private const WILDCARD_SCRIPT_SOURCES = ['*', 'http:', 'https:', 'data:'];

    /**
     * Sources of frame-ancestors that let any site frame the pages.
     */
    private const ANY_SITE_ANCESTORS = ['*', 'http:', 'https:'];

    /**
     * Fallback chains of the directives the checks read.
     *
     * @see https://www.w3.org/TR/CSP3/#directive-fallback-list
     */
    private const FALLBACKS = [
        'script-src' => ['default-src'],
        'script-src-elem' => ['script-src', 'default-src'],
        'script-src-attr' => ['script-src', 'default-src'],
        'object-src' => ['default-src'],
    ];

    /**
     * Path patterns matching every request path.
     */
    private const CATCH_ALL_PATTERNS = ['', '^', '/', '^/', '.', '^.', '.*', '^.*', '.*$', '^.*$', '.+', '^.+', '.+$', '^.+$', '/.*', '^/.*', '/.*$', '^/.*$'];

    /**
     * Reads a PHP setting, as ini_get() does.
     */
    private \Closure $iniGet;

    public function __construct(?\Closure $iniGet = null)
    {
        $this->iniGet = $iniGet ?? \Closure::fromCallable('ini_get');
    }

    /**
     * @param array<mixed>      $config         the processed configuration of the bundle
     * @param array<mixed>|null $sessionOptions the "session.storage.options" parameter, null when sessions are disabled
     *
     * @return list<Finding> the findings, the most severe first
     */
    public function check(array $config, ?array $sessionOptions = null): array
    {
        $checks = [
            $this->checkHsts($config),
            $this->checkContentType($config),
            $this->checkFraming($config),
            $this->checkReferrerPolicy($config),
            $this->checkPermissionsPolicy($config),
            $this->checkContentSecurityPolicy($config),
            $this->checkCrossOriginPolicies($config),
            $this->checkSessionCookie($config, $sessionOptions),
            $this->checkExternalRedirects($config),
            $this->checkXssProtection($config),
        ];

        $findings = [];
        foreach ($checks as $check) {
            foreach ($check as $finding) {
                $findings[] = $finding;
            }
        }

        $sorted = [];
        foreach (Finding::LEVELS as $level) {
            foreach ($findings as $finding) {
                if ($level === $finding->getLevel()) {
                    $sorted[] = $finding;
                }
            }
        }

        return $sorted;
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkHsts(array $config): \Generator
    {
        $forcedSsl = self::getArray($config, 'forced_ssl') ?? [];

        if (!self::isTrue($forcedSsl, 'enabled')) {
            yield new Finding(
                Finding::WARNING,
                'hsts.missing',
                self::isTrue(self::getArray($config, 'flexible_ssl') ?? [], 'enabled')
                    ? 'No Strict-Transport-Security header is sent: flexible_ssl keeps plain HTTP open, only forced_ssl sends this header.'
                    : 'No Strict-Transport-Security header is sent: forced_ssl is not enabled.',
                'Enable forced_ssl with hsts_max_age: 31536000, or set the header in the web server or the CDN.'
            );

            return;
        }

        $maxAge = $forcedSsl['hsts_max_age'] ?? null;
        if (null !== $maxAge && !is_numeric($maxAge)) {
            return;
        }

        $maxAge = (int) $maxAge;
        if ($maxAge <= 0) {
            yield new Finding(
                Finding::WARNING,
                'hsts.missing',
                'forced_ssl redirects to HTTPS but sends no Strict-Transport-Security header: hsts_max_age is not set.',
                'Set forced_ssl.hsts_max_age to 31536000 (one year).'
            );

            return;
        }

        if ($maxAge < self::ONE_YEAR) {
            yield new Finding(
                Finding::WARNING,
                'hsts.max_age',
                \sprintf('Strict-Transport-Security lasts %d seconds, less than one year.', $maxAge),
                'Set forced_ssl.hsts_max_age to 31536000 or more.'
            );
        }

        $subdomains = self::isTrue($forcedSsl, 'hsts_subdomains');
        if (!$subdomains) {
            yield new Finding(
                Finding::INFO,
                'hsts.subdomains',
                'Strict-Transport-Security does not cover the subdomains.',
                'Set forced_ssl.hsts_subdomains to true once every subdomain serves HTTPS.'
            );
        }

        if (self::isTrue($forcedSsl, 'hsts_preload') && (!$subdomains || $maxAge < self::ONE_YEAR)) {
            yield new Finding(
                Finding::WARNING,
                'hsts.preload',
                'forced_ssl.hsts_preload is set, but the HSTS preload list also requires includeSubDomains and a max-age of one year or more.',
                'Set forced_ssl.hsts_subdomains to true and forced_ssl.hsts_max_age to 31536000 or more, or remove hsts_preload.'
            );
        }
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkContentType(array $config): \Generator
    {
        if (!self::isTrue(self::getArray($config, 'content_type') ?? [], 'nosniff')) {
            yield new Finding(
                Finding::WARNING,
                'nosniff.missing',
                'No X-Content-Type-Options header is sent: browsers may guess the type of a response and run it as a script or a style sheet.',
                'Set content_type.nosniff to true.'
            );
        }
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkFraming(array $config): \Generator
    {
        $ancestors = self::getEffectiveSources(self::getEnforcedDirectives($config), 'frame-ancestors');
        $openAncestors = null === $ancestors ? [] : array_values(array_intersect($ancestors[1], self::ANY_SITE_ANCESTORS));
        $frameAncestors = null !== $ancestors && [] === $openAncestors;
        $paths = self::getArray(self::getArray($config, 'clickjacking') ?? [], 'paths') ?? [];

        if ([] !== $openAncestors) {
            // X-Frame-Options does not make up for it: browsers ignore it when an enforced policy sets frame-ancestors
            yield new Finding(
                Finding::WARNING,
                'framing.missing',
                \sprintf('Any site can frame the pages: frame-ancestors in csp.enforce allows %s, and browsers ignore X-Frame-Options when an enforced policy sets frame-ancestors.', implode(', ', $openAncestors)),
                'List the sites that may frame the pages in frame-ancestors, or set it to [\'none\'] or [\'self\'].'
            );

            yield from self::checkRuleOrder('clickjacking', 'framing.unreachable_rule', $paths);

            return;
        }

        if ([] === $paths && !$frameAncestors) {
            yield new Finding(
                Finding::WARNING,
                'framing.missing',
                'Any site can frame the pages: neither clickjacking nor an enforced frame-ancestors directive is configured.',
                'Configure clickjacking with the path \'^/.*\' set to DENY, or add frame-ancestors: [\'none\'] to csp.enforce.'
            );

            return;
        }

        $allowFrom = [];
        $onlyAllow = true;
        foreach ($paths as $pattern => $options) {
            $header = \is_array($options) ? ($options['header'] ?? null) : null;
            if (\is_string($header) && 0 === strpos($header, 'ALLOW-FROM')) {
                $allowFrom[] = (string) $pattern;
            }
            $onlyAllow = $onlyAllow && 'ALLOW' === $header;
        }

        if ($onlyAllow && !$frameAncestors) {
            yield new Finding(
                Finding::WARNING,
                'framing.missing',
                'Any site can frame the pages: every clickjacking rule is set to ALLOW, which sends no X-Frame-Options header, and no enforced frame-ancestors directive is configured.',
                'Set the clickjacking path \'^/.*\' to DENY, after the paths that may be framed, or add frame-ancestors: [\'none\'] to csp.enforce.'
            );
        }

        if ([] !== $allowFrom && !$frameAncestors) {
            yield new Finding(
                Finding::WARNING,
                'framing.allow_from',
                \sprintf('clickjacking sends X-Frame-Options: ALLOW-FROM for %s: browsers ignore this value, so any site can frame these pages.', self::quoteList($allowFrom)),
                'Allow the sites that may frame these pages with the frame-ancestors directive of csp.enforce.'
            );
        }

        yield from self::checkRuleOrder('clickjacking', 'framing.unreachable_rule', $paths);
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkReferrerPolicy(array $config): \Generator
    {
        $referrerPolicy = self::getArray($config, 'referrer_policy') ?? [];

        if (!self::isTrue($referrerPolicy, 'enabled')) {
            yield new Finding(
                Finding::WARNING,
                'referrer_policy.missing',
                'No Referrer-Policy header is sent: the policy is left to each browser.',
                'Enable referrer_policy with the policy strict-origin-when-cross-origin, or a stricter one.'
            );

            return;
        }

        // Browsers apply the last policy of the list they support
        $effective = null;
        foreach (self::getArray($referrerPolicy, 'policies') ?? [] as $policy) {
            if (\is_string($policy) && '' !== $policy) {
                $effective = $policy;
            }
        }

        if (null !== $effective && \in_array($effective, self::LEAKING_REFERRER_POLICIES, true)) {
            yield new Finding(
                Finding::WARNING,
                'referrer_policy.weak',
                \sprintf('The Referrer-Policy that applies is "%s": browsers apply the last policy of the list, and this one sends the full URL to other origins.', $effective),
                'End referrer_policy.policies with strict-origin-when-cross-origin, or a stricter policy.'
            );
        }
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkPermissionsPolicy(array $config): \Generator
    {
        $permissionsPolicy = self::getArray($config, 'permissions_policy') ?? [];

        if (!self::isTrue($permissionsPolicy, 'enabled')) {
            yield new Finding(
                Finding::WARNING,
                'permissions_policy.missing',
                'No Permissions-Policy header is sent: every script of the page, an injected one included, can request any browser feature, such as the camera or the geolocation.',
                'Enable permissions_policy and disable the features the application does not use, e.g. camera: [] and microphone: [].'
            );

            return;
        }

        foreach (self::getArray($permissionsPolicy, 'policies') ?? [] as $values) {
            if (null !== $values) {
                return;
            }
        }

        yield new Finding(
            Finding::WARNING,
            'permissions_policy.empty',
            'permissions_policy is enabled but sets no feature, so the Permissions-Policy header is empty.',
            'List the features the application does not use under permissions_policy.policies, each with an empty list.'
        );
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkContentSecurityPolicy(array $config): \Generator
    {
        $csp = self::getArray($config, 'csp') ?? [];
        $recommendation = 'Configure csp.enforce, starting from default-src: [\'none\'] and allowing only the sources the pages need.';

        if (!self::isTrue($csp, 'enabled')) {
            yield new Finding(Finding::WARNING, 'csp.missing', 'No Content-Security-Policy header is sent: csp is disabled.', $recommendation);

            return;
        }

        $kind = 'enforce';
        $directives = self::getDirectives($csp, 'enforce');
        if ([] === $directives) {
            $kind = 'report';
            $directives = self::getDirectives($csp, 'report');

            if ([] === $directives) {
                yield new Finding(Finding::WARNING, 'csp.missing', 'No Content-Security-Policy header is sent: neither csp.enforce nor csp.report sets a directive.', $recommendation);

                return;
            }

            yield new Finding(
                Finding::INFO,
                'csp.report_only',
                'The Content Security Policy is only reported (csp.report): browsers block nothing.',
                'Once the reports are quiet, move the policy to csp.enforce.'
            );
        }

        $scriptPolicies = [];
        foreach (['script-src', 'script-src-elem', 'script-src-attr'] as $name) {
            $effective = self::getEffectiveSources($directives, $name);
            if (null !== $effective) {
                $scriptPolicies[$effective[0]] = $effective[1];
            }
        }

        if ([] === $scriptPolicies) {
            yield new Finding(
                Finding::WARNING,
                'csp.script_src',
                \sprintf('csp.%s does not restrict scripts: it sets neither script-src nor default-src.', $kind),
                'Set script-src, and allow inline scripts by nonce or hash only.'
            );
        }

        foreach ($scriptPolicies as $directive => $sources) {
            $label = \sprintf('%s in csp.%s', $directive, $kind);
            $strictDynamic = self::hasKeyword($sources, 'strict-dynamic');

            if (self::hasKeyword($sources, 'unsafe-eval')) {
                yield new Finding(
                    Finding::ERROR,
                    'csp.unsafe_eval',
                    \sprintf('%s allows \'unsafe-eval\': injected code can run strings as scripts, with eval() and the like.', $label),
                    'Remove \'unsafe-eval\'. If WebAssembly needs it, use \'wasm-unsafe-eval\' instead.'
                );
            }

            if (self::hasKeyword($sources, 'unsafe-inline') && !$strictDynamic && !self::hasSignature($sources)) {
                yield new Finding(
                    Finding::WARNING,
                    'csp.unsafe_inline',
                    \sprintf('%s allows \'unsafe-inline\': unless the response carries a nonce or a hash, any injected inline script runs.', $label),
                    'Allow inline scripts by nonce (csp_nonce() in Twig) or by hash, and remove \'unsafe-inline\': the bundle adds it next to them for the browsers that only support CSP Level 1 (level1_fallback).'
                );
            }

            $wildcards = $strictDynamic ? [] : array_values(array_intersect($sources, self::WILDCARD_SCRIPT_SOURCES));
            if ([] !== $wildcards) {
                yield new Finding(
                    Finding::ERROR,
                    'csp.script_wildcard',
                    \sprintf('%s allows scripts from %s, a source any attacker can serve a script from.', $label, implode(', ', $wildcards)),
                    'List the hosts, or better the files, scripts come from; or use \'strict-dynamic\' with nonces.'
                );
            }
        }

        if (null === self::getEffectiveSources($directives, 'object-src')) {
            yield new Finding(
                Finding::INFO,
                'csp.object_src',
                \sprintf('csp.%s does not restrict plugins and embedded objects: it sets neither object-src nor default-src.', $kind),
                'Add object-src: [\'none\'].'
            );
        }

        if (!isset($directives['base-uri'])) {
            yield new Finding(
                Finding::INFO,
                'csp.base_uri',
                \sprintf('csp.%s does not set base-uri, which default-src does not cover: an injected <base> tag can change where relative script URLs load from.', $kind),
                'Add base-uri: [\'none\'], or [\'self\'] if the pages use a <base> tag.'
            );
        }

        if (!isset($directives['default-src'])) {
            yield new Finding(
                Finding::INFO,
                'csp.default_src',
                \sprintf('csp.%s does not set default-src: every directive it leaves out allows any source.', $kind),
                'Add default-src: [\'none\'], then allow each type of resource the pages load.'
            );
        }
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkCrossOriginPolicies(array $config): \Generator
    {
        $isolation = self::getArray($config, 'cross_origin_isolation') ?? [];
        $paths = self::isTrue($isolation, 'enabled') ? self::getArray($isolation, 'paths') ?? [] : [];

        $corp = false;
        foreach ($paths as $pattern => $options) {
            if (!\is_array($options)) {
                continue;
            }

            $corp = $corp || isset($options['corp']);
            $coep = $options['coep'] ?? null;
            $coop = $options['coop'] ?? null;

            if (\in_array($coep, ['require-corp', 'credentialless'], true) && 'same-origin' !== $coop) {
                yield new Finding(
                    Finding::INFO,
                    'isolation.incomplete',
                    \sprintf('The path "%s" sends Cross-Origin-Embedder-Policy without Cross-Origin-Opener-Policy: same-origin, so its pages are not cross-origin isolated.', $pattern),
                    'Add coop: same-origin to this path if its pages need cross-origin isolation (SharedArrayBuffer, precise timers), otherwise COEP is not needed.'
                );
            }

            if (self::isTrue($options, 'report_only') && null === ($options['report_to'] ?? null) && (null !== $coep || null !== $coop)) {
                yield new Finding(
                    Finding::WARNING,
                    'isolation.report_to',
                    \sprintf('The path "%s" sends its policies in Report-Only mode without report_to: browsers have nowhere to send the reports.', $pattern),
                    'Set report_to to the name of an endpoint declared under reporting_endpoints.'
                );
            }
        }

        if (!$corp) {
            yield new Finding(
                Finding::WARNING,
                'corp.missing',
                'No Cross-Origin-Resource-Policy header is sent: any site can embed the responses of the application.',
                'Enable cross_origin_isolation and set corp: same-site (or same-origin) on the path \'^/.*\', with cross-origin on the paths of public assets.'
            );
        }

        yield from self::checkRuleOrder('cross_origin_isolation', 'isolation.unreachable_rule', $paths);
    }

    /**
     * @param array<mixed>      $config
     * @param array<mixed>|null $options
     *
     * @return \Generator<Finding>
     */
    private function checkSessionCookie(array $config, ?array $options): \Generator
    {
        if (null === $options) {
            return;
        }

        // Options Symfony leaves out are those of PHP
        $name = $options['name'] ?? ($this->iniGet)('session.name');
        $name = \is_string($name) && '' !== $name ? $name : 'PHPSESSID';
        $secure = $options['cookie_secure'] ?? ($this->iniGet)('session.cookie_secure');
        $httpOnly = $options['cookie_httponly'] ?? ($this->iniGet)('session.cookie_httponly');
        $sameSite = $options['cookie_samesite'] ?? ($this->iniGet)('session.cookie_samesite');

        $signedCookies = self::getArray(self::getArray($config, 'signed_cookie') ?? [], 'names') ?? [];
        if (\in_array('*', $signedCookies, true) || \in_array($name, $signedCookies, true)) {
            yield new Finding(
                Finding::ERROR,
                'session_cookie.signed',
                \sprintf('signed_cookie signs the session cookie "%s": users can no longer log in once it is signed.', $name),
                'List the cookies to sign by name in signed_cookie.names, and leave the session cookie out.'
            );
        }

        if ('auto' !== $secure && !self::toBool($secure)) {
            yield new Finding(
                Finding::WARNING,
                'session_cookie.secure',
                \sprintf('The session cookie "%s" is not Secure: browsers send it over plain HTTP.', $name),
                'Set framework.session.cookie_secure to auto, or true.'
            );
        }

        if (!self::toBool($httpOnly)) {
            yield new Finding(
                Finding::WARNING,
                'session_cookie.httponly',
                \sprintf('The session cookie "%s" is not HttpOnly: scripts, injected ones included, can read it.', $name),
                'Set framework.session.cookie_httponly to true.'
            );
        }

        if (!\is_string($sameSite) || !\in_array(strtolower($sameSite), ['lax', 'strict'], true)) {
            yield new Finding(
                Finding::WARNING,
                'session_cookie.samesite',
                \sprintf('The session cookie "%s" has no SameSite restriction: browsers may send it with cross-site requests, which opens the way to CSRF.', $name),
                'Set framework.session.cookie_samesite to lax, or strict.'
            );
        }

        if (0 !== stripos($name, '__Host-') && 0 !== stripos($name, '__Secure-')) {
            yield new Finding(
                Finding::INFO,
                'session_cookie.prefix',
                \sprintf('The name of the session cookie "%s" has no __Host- prefix.', $name),
                'Prefix the name with __Host- (framework.session.name): browsers then reject the cookie unless it is Secure, with Path=/ and no Domain. This requires HTTPS, in development too.'
            );
        }
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkExternalRedirects(array $config): \Generator
    {
        $externalRedirects = self::getArray($config, 'external_redirects');
        $recommendation = 'Set external_redirects.abort to true, or override to a route or a URL, and list the hosts the application redirects to in allow_list.';

        if (null === $externalRedirects) {
            yield new Finding(Finding::INFO, 'external_redirects.missing', 'Redirects to other sites are not checked: external_redirects is not configured.', $recommendation);

            return;
        }

        if (self::isTrue($externalRedirects, 'abort') || null !== ($externalRedirects['override'] ?? null)) {
            return;
        }

        yield new Finding(
            Finding::INFO,
            'external_redirects.log_only',
            self::isTrue($externalRedirects, 'log')
                ? 'external_redirects logs the redirects to other sites, but does not block them.'
                : 'external_redirects neither blocks nor logs the redirects to other sites.',
            $recommendation
        );
    }

    /**
     * @param array<mixed> $config
     *
     * @return \Generator<Finding>
     */
    private function checkXssProtection(array $config): \Generator
    {
        if (self::isTrue(self::getArray($config, 'xss_protection') ?? [], 'enabled')) {
            yield new Finding(
                Finding::WARNING,
                'xss_protection.enabled',
                'xss_protection sends X-XSS-Protection: 1, which turns on a filter browsers have removed, and that could be abused to leak data across sites.',
                'Set xss_protection.enabled to false, so that the bundle sends X-XSS-Protection: 0, and rely on the Content Security Policy.'
            );
        }
    }

    /**
     * @param array<mixed> $rules the rules by path pattern, the first match applies
     *
     * @return \Generator<Finding>
     */
    private static function checkRuleOrder(string $section, string $id, array $rules): \Generator
    {
        $patterns = array_map('strval', array_keys($rules));

        foreach ($patterns as $position => $pattern) {
            if (!\in_array($pattern, self::CATCH_ALL_PATTERNS, true)) {
                continue;
            }

            $unreachable = \array_slice($patterns, $position + 1);
            if ([] !== $unreachable) {
                yield new Finding(
                    Finding::WARNING,
                    $id,
                    \sprintf('The %s rule "%s" matches every path and comes first, so %s never apply.', $section, $pattern, self::quoteList($unreachable)),
                    'Move the catch-all rule after the others: the first rule matching the path applies.'
                );
            }

            return;
        }
    }

    /**
     * Directives sent by the enforced policy.
     *
     * @param array<mixed> $config
     *
     * @return array<string, list<string>>
     */
    private static function getEnforcedDirectives(array $config): array
    {
        $csp = self::getArray($config, 'csp') ?? [];

        return self::isTrue($csp, 'enabled') ? self::getDirectives($csp, 'enforce') : [];
    }

    /**
     * Directives a policy sends, with their sources.
     *
     * @param array<mixed> $csp
     *
     * @return array<string, list<string>>
     */
    private static function getDirectives(array $csp, string $kind): array
    {
        $directives = [];
        foreach (self::getArray($csp, $kind) ?? [] as $name => $value) {
            if (!\is_string($name) || \in_array($name, ['level1_fallback', 'browser_adaptive'], true)) {
                continue;
            }

            if (true === $value) {
                $directives[$name] = [];
            } elseif (\is_string($value) && '' !== $value) {
                $directives[$name] = [$value];
            } elseif (\is_array($value) && [] !== $value) {
                $directives[$name] = array_values(array_filter($value, 'is_string'));
            }
        }

        return $directives;
    }

    /**
     * The directive that applies, following the fallback chain, and its sources in lower case.
     *
     * @param array<string, list<string>> $directives
     *
     * @return array{string, list<string>}|null
     */
    private static function getEffectiveSources(array $directives, string $name): ?array
    {
        foreach (array_merge([$name], self::FALLBACKS[$name] ?? []) as $candidate) {
            if (isset($directives[$candidate])) {
                $sources = preg_split('/\s+/', strtolower(implode(' ', $directives[$candidate])), -1, \PREG_SPLIT_NO_EMPTY);

                return [$candidate, false === $sources ? [] : $sources];
            }
        }

        return null;
    }

    /**
     * The bundle quotes keywords, so they may be configured with or without quotes.
     *
     * @param list<string> $sources
     */
    private static function hasKeyword(array $sources, string $keyword): bool
    {
        return \in_array($keyword, $sources, true) || \in_array("'".$keyword."'", $sources, true);
    }

    /**
     * @param list<string> $sources
     */
    private static function hasSignature(array $sources): bool
    {
        foreach ($sources as $source) {
            if (1 === preg_match('/^\'(?:nonce|sha256|sha384|sha512)-/', $source)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<mixed> $array
     *
     * @return array<mixed>|null
     */
    private static function getArray(array $array, string $key): ?array
    {
        return isset($array[$key]) && \is_array($array[$key]) ? $array[$key] : null;
    }

    /**
     * @param array<mixed> $array
     */
    private static function isTrue(array $array, string $key): bool
    {
        return true === ($array[$key] ?? null);
    }

    /**
     * @param mixed $value
     */
    private static function toBool($value): bool
    {
        return \is_bool($value) ? $value : (\is_scalar($value) && filter_var($value, \FILTER_VALIDATE_BOOLEAN));
    }

    /**
     * @param list<string> $values
     */
    private static function quoteList(array $values): string
    {
        return '"'.implode('", "', $values).'"';
    }
}
