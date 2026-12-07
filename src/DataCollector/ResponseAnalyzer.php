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

namespace Nelmio\SecurityBundle\DataCollector;

/**
 * Gives an indicative grade to the security headers of a response, and lists their weaknesses.
 *
 * The rules are close to those of securityheaders.com, not the same. The
 * response is read as the application sent it: a header the web server, a
 * proxy or a CDN adds is not visible here.
 *
 * @phpstan-type RawHeader array{name: string, value: string}
 * @phpstan-type CookieFlags array{name: string, secure: bool, http_only: bool, same_site: string|null, cleared: bool}
 * @phpstan-type GradedHeader array{name: string, state: 'present'|'missing'|'https_only', value: string|null, note: string|null, description: string, option: string}
 * @phpstan-type Warning array{level: 'error'|'warning'|'info', header: string, message: string}
 * @phpstan-type Analysis array{grade: string|null, capped: bool, headers: list<GradedHeader>, upcoming: list<GradedHeader>, warnings: list<Warning>}
 *
 * @internal
 */
final class ResponseAnalyzer
{
    /**
     * The headers the grade counts, with what each one does and the option of the bundle sending it.
     */
    public const GRADED_HEADERS = [
        'Strict-Transport-Security' => [
            'Makes browsers use HTTPS for the site, even when a link or the user asks for http://. Protects against SSL stripping and eavesdropping.',
            'forced_ssl.hsts_max_age',
        ],
        'Content-Security-Policy' => [
            'Tells the browser where the scripts, styles, frames and other resources of the page may come from. Protects against cross-site scripting (XSS) and other content injections.',
            'csp.enforce',
        ],
        'X-Frame-Options' => [
            'Tells the browser whether other sites may display the page in a frame. Protects against clickjacking. The frame-ancestors directive of the policy does the same in current browsers.',
            'clickjacking',
        ],
        'X-Content-Type-Options' => [
            'With nosniff, browsers do not guess the type of a response. Protects against files run as scripts or stylesheets when their content type says otherwise.',
            'content_type.nosniff',
        ],
        'Referrer-Policy' => [
            'Controls how much of the URL the Referer header sends to other sites. Protects against URLs, and the tokens they hold, leaking to other sites.',
            'referrer_policy',
        ],
        'Permissions-Policy' => [
            'Controls which browser features, such as the camera, the microphone or the location, the page and its frames may use.',
            'permissions_policy',
        ],
    ];

    /**
     * Headers the grade does not count yet.
     */
    public const UPCOMING_HEADERS = [
        'Cross-Origin-Opener-Policy' => [
            'Puts the page in its own browsing context group. Protects against other windows reaching it: tabnabbing and cross-site leaks.',
            'cross_origin_isolation',
        ],
        'Cross-Origin-Embedder-Policy' => [
            'Only lets the page load the cross-origin resources that allow it. With Cross-Origin-Opener-Policy, isolates the page from other origins.',
            'cross_origin_isolation',
        ],
        'Cross-Origin-Resource-Policy' => [
            'Tells which sites may load this resource. Protects against cross-site leaks and Spectre-type attacks.',
            'cross_origin_isolation',
        ],
    ];

    private const GRADES = ['A', 'B', 'C', 'D', 'E', 'F', 'F'];

    private const ONE_YEAR = 31536000;

    /**
     * Script sources any attacker can serve a script from.
     */
    private const WILDCARD_SOURCES = ['*', 'http:', 'https:', 'data:', 'blob:'];

    /**
     * @param list<RawHeader>   $headers       the headers of the response, without Set-Cookie
     * @param list<CookieFlags> $cookies       the cookies of the response
     * @param bool              $secure        whether the request came over HTTPS
     * @param bool              $hstsOverHttps whether the bundle sends Strict-Transport-Security over HTTPS
     * @param bool              $exposePhp     whether PHP adds an X-Powered-By header
     *
     * @return Analysis
     */
    public function analyze(array $headers, array $cookies, bool $secure, bool $redirect, bool $hstsOverHttps, bool $exposePhp): array
    {
        $values = [];
        foreach ($headers as $header) {
            $values[strtolower($header['name'])][] = $header['value'];
        }

        $policies = array_map([self::class, 'parsePolicy'], $values['content-security-policy'] ?? []);
        $warnings = [];

        $graded = [];
        foreach (self::GRADED_HEADERS as $name => [$description, $option]) {
            $value = self::first($values, $name);
            $state = null === $value ? 'missing' : 'present';
            $note = null;

            if (null === $value && 'Strict-Transport-Security' === $name && !$secure && $hstsOverHttps) {
                $state = 'https_only';
                $note = 'Browsers ignore it over HTTP: the bundle only sends it over HTTPS.';
            }

            if (null === $value && 'X-Frame-Options' === $name) {
                $frameAncestors = self::firstDirective($policies, 'frame-ancestors');
                if (null !== $frameAncestors) {
                    $state = 'present';
                    $value = 'frame-ancestors '.implode(' ', $frameAncestors);
                    $note = 'Covered by the frame-ancestors directive of the Content-Security-Policy header.';
                }
            }

            $graded[] = ['name' => $name, 'state' => $state, 'value' => $value, 'note' => $note, 'description' => $description, 'option' => $option];
        }

        $upcoming = [];
        foreach (self::UPCOMING_HEADERS as $name => [$description, $option]) {
            $value = self::first($values, $name);
            $upcoming[] = ['name' => $name, 'state' => null === $value ? 'missing' : 'present', 'value' => $value, 'note' => null, 'description' => $description, 'option' => $option];
        }

        if (!$secure) {
            $warnings[] = self::warning('info', 'HTTPS', 'This request came over HTTP: browsers ignore Strict-Transport-Security there, and send the cookies without the Secure attribute. Check the production site over HTTPS.');
        }

        foreach ([
            $this->checkPolicies($policies, null !== self::first($values, 'Content-Security-Policy-Report-Only')),
            $this->checkHsts(self::first($values, 'Strict-Transport-Security')),
            $this->checkFrameOptions(self::first($values, 'X-Frame-Options')),
            $this->checkContentTypeOptions(self::first($values, 'X-Content-Type-Options')),
            $this->checkReferrerPolicy(self::first($values, 'Referrer-Policy')),
            $this->checkPermissionsPolicy(self::first($values, 'Permissions-Policy')),
            $this->checkOtherHeaders($values, $exposePhp),
            $this->checkCookies($cookies),
        ] as $check) {
            foreach ($check as $warning) {
                $warnings[] = $warning;
            }
        }

        $missing = \count(array_filter($graded, static fn (array $header): bool => 'missing' === $header['state']));
        $serious = array_filter($warnings, static fn (array $warning): bool => 'info' !== $warning['level']);

        $grade = self::GRADES[$missing];
        $capped = 0 === $missing && [] !== $serious;
        if (0 === $missing && [] === $serious) {
            $grade = 'A+';
        }

        return [
            'grade' => $redirect ? null : $grade,
            'capped' => !$redirect && $capped,
            'headers' => $graded,
            'upcoming' => $upcoming,
            'warnings' => self::sort($warnings),
        ];
    }

    /**
     * The directives of a policy, by name. A directive repeated in the same policy is ignored, as browsers do.
     *
     * @return array<string, list<string>>
     */
    public static function parsePolicy(string $value): array
    {
        $directives = [];
        foreach (explode(';', $value) as $directive) {
            $tokens = preg_split('/\s+/', trim($directive), -1, \PREG_SPLIT_NO_EMPTY);
            if (false === $tokens || [] === $tokens) {
                continue;
            }

            $name = strtolower(array_shift($tokens));
            if (!isset($directives[$name])) {
                $directives[$name] = $tokens;
            }
        }

        return $directives;
    }

    /**
     * A weakness of the enforced policies is only reported when each of them has it: a resource has to pass every policy.
     *
     * @param list<array<string, list<string>>> $policies
     *
     * @return \Generator<Warning>
     */
    private function checkPolicies(array $policies, bool $reportOnly): \Generator
    {
        $header = 'Content-Security-Policy';

        if ([] === $policies) {
            if ($reportOnly) {
                yield self::warning('warning', $header, 'The policy is only sent as Content-Security-Policy-Report-Only: browsers report the violations, and block nothing.');
            }

            return;
        }

        if (self::every($policies, static fn (array $policy): bool => null === self::effective($policy, ['script-src-elem', 'script-src', 'default-src']))) {
            yield self::warning('warning', $header, 'The policy does not restrict scripts: it has neither script-src nor default-src.');
        } else {
            if (self::every($policies, static fn (array $policy): bool => self::allowsInline($policy, ['script-src-elem', 'script-src', 'default-src']))) {
                yield self::warning('warning', $header, 'script-src allows \'unsafe-inline\' without a nonce or a hash: any injected inline script runs.');
            } elseif (self::every($policies, static fn (array $policy): bool => self::has(self::effective($policy, ['script-src-elem', 'script-src', 'default-src']), "'unsafe-inline'"))) {
                yield self::warning('info', $header, 'script-src allows \'unsafe-inline\' next to nonces or hashes: browsers supporting them ignore it, only CSP Level 1 browsers use it.');
            }

            if (self::every($policies, static fn (array $policy): bool => self::has(self::effective($policy, ['script-src', 'default-src']), "'unsafe-eval'"))) {
                yield self::warning('warning', $header, 'script-src allows \'unsafe-eval\': strings can run as code through eval(), new Function() or setTimeout().');
            }

            if (self::every($policies, static fn (array $policy): bool => [] !== array_intersect(array_map('strtolower', self::effective($policy, ['script-src-elem', 'script-src', 'default-src']) ?? []), self::WILDCARD_SOURCES))) {
                yield self::warning('warning', $header, \sprintf('script-src allows scripts from any host (one of %s).', implode(', ', self::WILDCARD_SOURCES)));
            }
        }

        if (self::every($policies, static fn (array $policy): bool => null !== self::effective($policy, ['style-src-elem', 'style-src', 'default-src']) && self::allowsInline($policy, ['style-src-elem', 'style-src', 'default-src']))) {
            yield self::warning('info', $header, 'style-src allows \'unsafe-inline\' without a nonce or a hash: injected styles apply, and can leak the content of the page through CSS selectors.');
        }

        if (self::every($policies, static fn (array $policy): bool => !self::has(self::effective($policy, ['object-src', 'default-src']), "'none'"))) {
            yield self::warning('info', $header, 'object-src is not \'none\': plugins such as <object> and <embed> can load content.');
        }

        if (self::every($policies, static fn (array $policy): bool => !isset($policy['base-uri']))) {
            yield self::warning('info', $header, 'base-uri is not set, and default-src does not cover it: an injected <base> tag can change where the relative URLs of scripts point.');
        }
    }

    /**
     * @return \Generator<Warning>
     */
    private function checkHsts(?string $value): \Generator
    {
        if (null === $value) {
            return;
        }

        $header = 'Strict-Transport-Security';
        $directives = [];
        foreach (explode(';', strtolower($value)) as $directive) {
            $parts = explode('=', trim($directive), 2);
            $directives[trim($parts[0])] = trim($parts[1] ?? '', " \t\"");
        }

        $maxAge = isset($directives['max-age']) && ctype_digit($directives['max-age']) ? (int) $directives['max-age'] : null;
        if (null === $maxAge) {
            yield self::warning('error', $header, 'The header has no valid max-age: browsers ignore it.');

            return;
        }

        if ($maxAge < self::ONE_YEAR) {
            yield self::warning('warning', $header, \sprintf('max-age is %d seconds, less than one year (31536000).', $maxAge));
        }

        $subdomains = isset($directives['includesubdomains']);
        if (!$subdomains) {
            yield self::warning('info', $header, 'includeSubDomains is not set: the subdomains can still be reached over HTTP.');
        }

        if (isset($directives['preload']) && (!$subdomains || $maxAge < self::ONE_YEAR)) {
            yield self::warning('warning', $header, 'preload is set, but the preload list also requires includeSubDomains and a max-age of at least one year.');
        }
    }

    /**
     * @return \Generator<Warning>
     */
    private function checkFrameOptions(?string $value): \Generator
    {
        if (null === $value) {
            return;
        }

        $normalized = strtoupper(trim($value));
        if (0 === strpos($normalized, 'ALLOW-FROM')) {
            yield self::warning('warning', 'X-Frame-Options', 'ALLOW-FROM is obsolete: browsers ignore it, and let any site frame the page. Use the frame-ancestors directive of the policy.');
        } elseif (!\in_array($normalized, ['DENY', 'SAMEORIGIN'], true)) {
            yield self::warning('warning', 'X-Frame-Options', \sprintf('"%s" is not a valid value: browsers expect DENY or SAMEORIGIN.', $value));
        }
    }

    /**
     * @return \Generator<Warning>
     */
    private function checkContentTypeOptions(?string $value): \Generator
    {
        if (null !== $value && 'nosniff' !== strtolower(trim($value))) {
            yield self::warning('warning', 'X-Content-Type-Options', \sprintf('"%s" is not a valid value: the only one is nosniff.', $value));
        }
    }

    /**
     * @return \Generator<Warning>
     */
    private function checkReferrerPolicy(?string $value): \Generator
    {
        if (null === $value) {
            return;
        }

        // Browsers use the last policy of the list they support
        $policies = array_values(array_filter(array_map('trim', explode(',', strtolower($value))), static fn (string $policy): bool => '' !== $policy));
        $last = $policies[\count($policies) - 1] ?? '';

        if (\in_array($last, ['unsafe-url', 'no-referrer-when-downgrade'], true)) {
            yield self::warning('warning', 'Referrer-Policy', \sprintf('%s sends the full URL, query string included, to other sites.', $last));
        }
    }

    /**
     * @return \Generator<Warning>
     */
    private function checkPermissionsPolicy(?string $value): \Generator
    {
        if (null !== $value && '' === trim($value)) {
            yield self::warning('info', 'Permissions-Policy', 'The header is empty: it restricts no feature.');
        }
    }

    /**
     * @param array<string, list<string>> $values
     *
     * @return \Generator<Warning>
     */
    private function checkOtherHeaders(array $values, bool $exposePhp): \Generator
    {
        $xssProtection = self::first($values, 'X-XSS-Protection');
        if (null !== $xssProtection && '0' !== trim($xssProtection)) {
            yield self::warning('warning', 'X-XSS-Protection', 'The XSS auditor of old browsers can be abused to leak data or disable scripts of the page: send 0, or no header.');
        }

        $allowOrigin = self::first($values, 'Access-Control-Allow-Origin');
        if ('*' === (null === $allowOrigin ? null : trim($allowOrigin))) {
            yield self::warning('warning', 'Access-Control-Allow-Origin', 'Any site can read this response from the browser of the user.');
        }

        $poweredBy = self::first($values, 'X-Powered-By');
        if (null !== $poweredBy) {
            yield self::warning('warning', 'X-Powered-By', \sprintf('The header reveals the software of the server (%s).', $poweredBy));
        } elseif ($exposePhp) {
            yield self::warning('warning', 'X-Powered-By', 'PHP adds an X-Powered-By header with its version: set expose_php to Off in php.ini.');
        }

        $server = self::first($values, 'Server');
        if (null !== $server && 1 === preg_match('/\d/', $server)) {
            yield self::warning('info', 'Server', \sprintf('The header reveals the version of the server (%s).', $server));
        }
    }

    /**
     * @param list<CookieFlags> $cookies
     *
     * @return \Generator<Warning>
     */
    private function checkCookies(array $cookies): \Generator
    {
        foreach ($cookies as $cookie) {
            if ($cookie['cleared']) {
                continue;
            }

            $header = \sprintf('Set-Cookie: %s', $cookie['name']);
            $sameSite = null === $cookie['same_site'] ? null : strtolower($cookie['same_site']);

            if (!$cookie['secure']) {
                yield self::warning('none' === $sameSite ? 'error' : 'warning', $header, 'none' === $sameSite
                    ? 'SameSite=None without Secure: browsers reject the cookie.'
                    : 'The cookie has no Secure attribute: it is also sent over HTTP, where the network can read it.');
            }

            if (!$cookie['http_only']) {
                yield self::warning('info', $header, 'The cookie has no HttpOnly attribute: scripts can read it, injected ones included.');
            }

            if (null === $sameSite) {
                yield self::warning('info', $header, 'The cookie has no SameSite attribute: browsers that do not default to Lax send it with cross-site requests.');
            }
        }
    }

    /**
     * @param list<array<string, list<string>>>           $policies
     * @param callable(array<string, list<string>>): bool $test
     */
    private static function every(array $policies, callable $test): bool
    {
        foreach ($policies as $policy) {
            if (!$test($policy)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, list<string>> $values
     */
    private static function first(array $values, string $name): ?string
    {
        return $values[strtolower($name)][0] ?? null;
    }

    /**
     * @param list<array<string, list<string>>> $policies
     *
     * @return list<string>|null
     */
    private static function firstDirective(array $policies, string $name): ?array
    {
        foreach ($policies as $policy) {
            if (isset($policy[$name])) {
                return $policy[$name];
            }
        }

        return null;
    }

    /**
     * The sources of the first directive of the fallback list the policy sets.
     *
     * @param array<string, list<string>> $policy
     * @param list<string>                $fallbacks
     *
     * @return list<string>|null
     */
    private static function effective(array $policy, array $fallbacks): ?array
    {
        foreach ($fallbacks as $name) {
            if (isset($policy[$name])) {
                return $policy[$name];
            }
        }

        return null;
    }

    /**
     * @param array<string, list<string>> $policy
     * @param list<string>                $fallbacks
     */
    private static function allowsInline(array $policy, array $fallbacks): bool
    {
        $sources = self::effective($policy, $fallbacks);

        if (null === $sources) {
            return true;
        }

        if (!self::has($sources, "'unsafe-inline'")) {
            return false;
        }

        foreach ($sources as $source) {
            if (1 === preg_match("/^'(nonce-|sha(256|384|512)-|strict-dynamic')/i", $source)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param list<string>|null $sources
     */
    private static function has(?array $sources, string $keyword): bool
    {
        return null !== $sources && \in_array($keyword, array_map('strtolower', $sources), true);
    }

    /**
     * @param 'error'|'warning'|'info' $level
     *
     * @return Warning
     */
    private static function warning(string $level, string $header, string $message): array
    {
        return ['level' => $level, 'header' => $header, 'message' => $message];
    }

    /**
     * @param list<Warning> $warnings
     *
     * @return list<Warning>
     */
    private static function sort(array $warnings): array
    {
        $sorted = [];
        foreach (['error', 'warning', 'info'] as $level) {
            foreach ($warnings as $warning) {
                if ($level === $warning['level']) {
                    $sorted[] = $warning;
                }
            }
        }

        return $sorted;
    }
}
