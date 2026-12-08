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

namespace Nelmio\SecurityBundle\Tests\SecurityCheck;

use Nelmio\SecurityBundle\DependencyInjection\Configuration;
use Nelmio\SecurityBundle\SecurityCheck\ConfigurationChecker;
use Nelmio\SecurityBundle\SecurityCheck\Finding;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;

final class ConfigurationCheckerTest extends TestCase
{
    /**
     * A session cookie meeting every check.
     */
    private const SESSION = [
        'name' => '__Host-SESSION',
        'cookie_secure' => 'auto',
        'cookie_httponly' => true,
        'cookie_samesite' => 'lax',
    ];

    /**
     * The PHP defaults, which apply to the session options Symfony leaves out.
     */
    private const PHP_INI = [
        'session.name' => 'PHPSESSID',
        'session.cookie_secure' => '0',
        'session.cookie_httponly' => '0',
        'session.cookie_samesite' => '',
    ];

    public function testTheBaselineHasNoFinding(): void
    {
        self::assertSame([], $this->check(self::baseline(), self::SESSION));
    }

    public function testDefaultConfiguration(): void
    {
        self::assertSame([
            'hsts.missing',
            'nosniff.missing',
            'framing.missing',
            'referrer_policy.missing',
            'permissions_policy.missing',
            'csp.missing',
            'corp.missing',
            'external_redirects.missing',
        ], $this->check([], null));
    }

    /**
     * @dataProvider provideDeviations
     *
     * @param array<string, mixed>      $config
     * @param array<string, mixed>|null $session
     * @param list<string>              $expected
     */
    public function testDeviationFromTheBaseline(array $config, ?array $session, array $expected): void
    {
        self::assertSame($expected, $this->check($config, $session));
    }

    /**
     * ALLOW-FROM is deprecated since 3.10: the configuration reports it, and 4.0 refuses it.
     *
     * @group legacy
     *
     * @dataProvider provideAllowFromDeviations
     *
     * @param array<string, mixed> $config
     * @param list<string>         $expected
     */
    public function testDeviationFromTheBaselineWithAllowFrom(array $config, array $expected): void
    {
        $findings = null;
        $deprecations = [];
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$deprecations, &$previousHandler): bool {
            if (\E_USER_DEPRECATED === $type) {
                $deprecations[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $findings = $this->check($config, self::SESSION);
        } finally {
            restore_error_handler();
        }

        self::assertSame($expected, $findings);
        self::assertCount(1, $deprecations);
        self::assertStringContainsString('"ALLOW-FROM https://partner.example.com" of a "nelmio_security.clickjacking.paths" option is deprecated', $deprecations[0]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, list<string>}>
     */
    public static function provideAllowFromDeviations(): iterable
    {
        $withoutFrameAncestors = self::baseline();
        $withoutFrameAncestors['csp']['enforce']['frame-ancestors'] = [];

        yield 'ALLOW-FROM without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW-FROM https://partner.example.com', '^/.*' => 'DENY']]]), ['framing.allow_from']];
        yield 'ALLOW-FROM with frame-ancestors' => [self::baselineWith('clickjacking', ['paths' => ['^/embed' => 'ALLOW-FROM https://partner.example.com', '^/.*' => 'DENY']]), []];
        yield 'ALLOW and ALLOW-FROM without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW-FROM https://partner.example.com', '^/.*' => 'ALLOW']]]), ['framing.allow_from']];
        yield 'frame-ancestors open to any site, with ALLOW-FROM' => [array_replace(self::baselineWithFrameAncestors(['*']), ['clickjacking' => ['paths' => ['^/.*' => 'ALLOW-FROM https://partner.example.com']]]), ['framing.missing']];
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>|null, list<string>}>
     */
    public static function provideDeviations(): iterable
    {
        // Strict-Transport-Security
        yield 'forced_ssl disabled' => [self::baselineWithout('forced_ssl'), self::SESSION, ['hsts.missing']];
        yield 'forced_ssl without max-age' => [self::baselineWith('forced_ssl', ['enabled' => true]), self::SESSION, ['hsts.missing']];
        yield 'max-age of zero' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 0, 'hsts_subdomains' => true]), self::SESSION, ['hsts.missing']];
        yield 'max-age one second short of a year' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 31535999, 'hsts_subdomains' => true]), self::SESSION, ['hsts.max_age']];
        yield 'max-age as a numeric string' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => '31536000', 'hsts_subdomains' => true]), self::SESSION, []];
        yield 'max-age not resolved' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 'unknown', 'hsts_subdomains' => true]), self::SESSION, []];
        yield 'without subdomains' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 31536000]), self::SESSION, ['hsts.subdomains']];
        yield 'preload without subdomains' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 31536000, 'hsts_preload' => true]), self::SESSION, ['hsts.preload', 'hsts.subdomains']];
        yield 'preload with a short max-age' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 2592000, 'hsts_subdomains' => true, 'hsts_preload' => true]), self::SESSION, ['hsts.max_age', 'hsts.preload']];
        yield 'preload meeting its requirements' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 63072000, 'hsts_subdomains' => true, 'hsts_preload' => true]), self::SESSION, []];
        yield 'preload with a max-age of exactly one year' => [self::baselineWith('forced_ssl', ['enabled' => true, 'hsts_max_age' => 31536000, 'hsts_subdomains' => true, 'hsts_preload' => true]), self::SESSION, []];

        // X-Content-Type-Options
        yield 'nosniff disabled' => [self::baselineWith('content_type', ['nosniff' => false]), self::SESSION, ['nosniff.missing']];
        yield 'content_type not configured' => [self::baselineWithout('content_type'), self::SESSION, ['nosniff.missing']];

        // Framing
        $withoutFrameAncestors = self::baseline();
        unset($withoutFrameAncestors['clickjacking']);
        $withoutFrameAncestors['csp']['enforce']['frame-ancestors'] = [];
        $reportedFrameAncestors = $withoutFrameAncestors;
        $reportedFrameAncestors['csp']['report'] = ['frame-ancestors' => ['none']];
        yield 'frame-ancestors without clickjacking' => [self::baselineWithout('clickjacking'), self::SESSION, []];
        yield 'neither clickjacking nor frame-ancestors' => [$withoutFrameAncestors, self::SESSION, ['framing.missing']];
        yield 'frame-ancestors reported only' => [$reportedFrameAncestors, self::SESSION, ['framing.missing']];
        yield 'clickjacking without paths' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => []]]), self::SESSION, ['framing.missing']];
        yield 'ALLOW for every path without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/.*' => 'ALLOW']]]), self::SESSION, ['framing.missing']];
        yield 'only ALLOW rules without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW', '^/widget' => 'ALLOW']]]), self::SESSION, ['framing.missing']];
        yield 'only ALLOW rules with frame-ancestors' => [self::baselineWith('clickjacking', ['paths' => ['^/.*' => 'ALLOW']]), self::SESSION, []];
        yield 'ALLOW before DENY without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW', '^/.*' => 'DENY']]]), self::SESSION, []];
        yield 'ALLOW before SAMEORIGIN without frame-ancestors' => [array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW', '^/.*' => 'SAMEORIGIN']]]), self::SESSION, []];
        yield 'frame-ancestors open to any site' => [self::baselineWithFrameAncestors(['*']), self::SESSION, ['framing.missing']];
        yield 'frame-ancestors open to any site, next to another source' => [self::baselineWithFrameAncestors(['self', '*']), self::SESSION, ['framing.missing']];
        yield 'frame-ancestors open to any HTTPS site' => [self::baselineWithFrameAncestors(['https:']), self::SESSION, ['framing.missing']];
        yield 'frame-ancestors open to any HTTP site' => [self::baselineWithFrameAncestors(['HTTP:']), self::SESSION, ['framing.missing']];
        yield 'frame-ancestors open to any site, without clickjacking' => [array_replace(self::baselineWithFrameAncestors(['*']), ['clickjacking' => ['paths' => []]]), self::SESSION, ['framing.missing']];
        yield 'frame-ancestors open to the subdomains of a site' => [self::baselineWithFrameAncestors(['https://*.example.com']), self::SESSION, []];
        yield 'frame-ancestors set to self' => [self::baselineWithFrameAncestors(['self']), self::SESSION, []];
        yield 'catch-all clickjacking rule first' => [self::baselineWith('clickjacking', ['paths' => ['^/.*' => 'DENY', '^/embed' => 'SAMEORIGIN', '^/widget' => 'ALLOW']]), self::SESSION, ['framing.unreachable_rule']];
        yield 'catch-all clickjacking rule last' => [self::baselineWith('clickjacking', ['paths' => ['^/embed' => 'SAMEORIGIN', '^/.*' => 'DENY']]), self::SESSION, []];
        yield 'home page rule first' => [self::baselineWith('clickjacking', ['paths' => ['^/$' => 'SAMEORIGIN', '^/.*' => 'DENY']]), self::SESSION, []];

        // Referrer-Policy
        yield 'referrer_policy disabled' => [self::baselineWithout('referrer_policy'), self::SESSION, ['referrer_policy.missing']];
        yield 'default referrer policies' => [self::baselineWith('referrer_policy', ['enabled' => true]), self::SESSION, ['referrer_policy.weak']];
        yield 'unsafe-url last' => [self::baselineWith('referrer_policy', ['enabled' => true, 'policies' => ['strict-origin-when-cross-origin', 'unsafe-url']]), self::SESSION, ['referrer_policy.weak']];
        yield 'unsafe-url overridden' => [self::baselineWith('referrer_policy', ['enabled' => true, 'policies' => ['unsafe-url', 'strict-origin-when-cross-origin']]), self::SESSION, []];
        yield 'empty policy last' => [self::baselineWith('referrer_policy', ['enabled' => true, 'policies' => ['same-origin', '']]), self::SESSION, []];

        // Permissions-Policy
        yield 'permissions_policy disabled' => [self::baselineWithout('permissions_policy'), self::SESSION, ['permissions_policy.missing']];
        yield 'permissions_policy without feature' => [self::baselineWith('permissions_policy', ['enabled' => true]), self::SESSION, ['permissions_policy.empty']];

        // Content-Security-Policy
        $enforce = self::baseline()['csp']['enforce'];
        yield 'csp disabled' => [self::baselineWith('csp', ['enabled' => false]), self::SESSION, ['csp.missing']];
        yield 'csp without directive' => [self::baselineWith('csp', []), self::SESSION, ['csp.missing']];
        yield 'reported policy only' => [self::baselineWith('csp', ['report' => $enforce]), self::SESSION, ['csp.report_only']];
        yield 'reported policy is checked' => [self::baselineWith('csp', ['report' => array_replace($enforce, ['script-src' => ['self', 'unsafe-eval']])]), self::SESSION, ['csp.unsafe_eval', 'csp.report_only']];
        yield 'no script restriction' => [self::baselineWith('csp', ['enforce' => ['object-src' => ['none'], 'base-uri' => ['none'], 'frame-ancestors' => ['none']]]), self::SESSION, ['csp.script_src', 'csp.default_src']];
        yield 'unsafe-eval' => [self::baselineWithScripts(['self', 'unsafe-eval']), self::SESSION, ['csp.unsafe_eval']];
        yield 'quoted unsafe-eval' => [self::baselineWithScripts(["'self'", "'unsafe-eval'"]), self::SESSION, ['csp.unsafe_eval']];
        yield 'unsafe-eval in default-src' => [self::baselineWith('csp', ['enforce' => array_replace($enforce, ['default-src' => ['self', 'unsafe-eval'], 'script-src' => []])]), self::SESSION, ['csp.unsafe_eval']];
        yield 'wasm-unsafe-eval' => [self::baselineWithScripts(['self', 'wasm-unsafe-eval']), self::SESSION, []];
        yield 'unsafe-inline' => [self::baselineWithScripts(['self', 'unsafe-inline']), self::SESSION, ['csp.unsafe_inline']];
        yield 'unsafe-inline in a single entry' => [self::baselineWithScripts(["'self' 'unsafe-inline'"]), self::SESSION, ['csp.unsafe_inline']];
        yield 'unsafe-inline with a hash' => [self::baselineWithScripts(['self', 'unsafe-inline', "'sha256-2BHt+1V2Fv2Dc7BMzKPkd8Hk2tVcLeF4h8zKKDZ7gVk='"]), self::SESSION, []];
        yield 'unsafe-inline with a nonce' => [self::baselineWithScripts(['self', 'unsafe-inline', "'nonce-Xk9v2q'"]), self::SESSION, []];
        yield 'unsafe-inline with an unquoted nonce' => [self::baselineWithScripts(['self', 'unsafe-inline', 'nonce-Xk9v2q']), self::SESSION, ['csp.unsafe_inline']];
        yield 'unsafe-inline with strict-dynamic' => [self::baselineWithScripts(['strict-dynamic', 'unsafe-inline']), self::SESSION, []];
        yield 'unsafe-inline in script-src-attr' => [self::baselineWith('csp', ['enforce' => array_replace($enforce, ['script-src-attr' => ['unsafe-inline']])]), self::SESSION, ['csp.unsafe_inline']];
        yield 'any host' => [self::baselineWithScripts(['*']), self::SESSION, ['csp.script_wildcard']];
        yield 'any HTTPS host' => [self::baselineWithScripts(['self', 'https:']), self::SESSION, ['csp.script_wildcard']];
        yield 'data: URLs' => [self::baselineWithScripts(['self', 'data:']), self::SESSION, ['csp.script_wildcard']];
        yield 'any HTTPS host with strict-dynamic' => [self::baselineWithScripts(['strict-dynamic', "'nonce-Xk9v2q'", 'https:']), self::SESSION, []];
        yield 'subdomain wildcard' => [self::baselineWithScripts(['self', 'https://*.example.com', 'cdn.example.net/app.v4.js']), self::SESSION, []];
        yield 'no object-src nor default-src' => [self::baselineWith('csp', ['enforce' => ['script-src' => ['self'], 'base-uri' => ['none'], 'frame-ancestors' => ['none']]]), self::SESSION, ['csp.object_src', 'csp.default_src']];
        yield 'object-src without default-src' => [self::baselineWith('csp', ['enforce' => ['script-src' => ['self'], 'object-src' => ['none'], 'base-uri' => ['none'], 'frame-ancestors' => ['none']]]), self::SESSION, ['csp.default_src']];
        yield 'no base-uri' => [self::baselineWith('csp', ['enforce' => array_replace($enforce, ['base-uri' => []])]), self::SESSION, ['csp.base_uri']];

        // Cross-Origin-Resource-Policy and cross-origin isolation
        yield 'cross_origin_isolation disabled' => [self::baselineWithout('cross_origin_isolation'), self::SESSION, ['corp.missing']];
        yield 'no corp' => [self::baselineWithIsolation(['^/.*' => ['coop' => 'same-origin']]), self::SESSION, ['corp.missing']];
        yield 'COEP without COOP' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'require-corp', 'corp' => 'same-origin']]), self::SESSION, ['isolation.incomplete']];
        yield 'COEP with a weaker COOP' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'credentialless', 'coop' => 'same-origin-allow-popups', 'corp' => 'same-origin']]), self::SESSION, ['isolation.incomplete']];
        yield 'isolated' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'require-corp', 'coop' => 'same-origin', 'corp' => 'same-origin']]), self::SESSION, []];
        yield 'COEP unsafe-none without COOP' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'unsafe-none', 'corp' => 'same-origin']]), self::SESSION, []];
        yield 'report only without report_to' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'require-corp', 'coop' => 'same-origin', 'corp' => 'same-origin', 'report_only' => true]]), self::SESSION, ['isolation.report_to']];
        yield 'report only with report_to' => [self::baselineWithIsolation(['^/.*' => ['coep' => 'require-corp', 'coop' => 'same-origin', 'corp' => 'same-origin', 'report_only' => true, 'report_to' => 'coi']]), self::SESSION, []];
        yield 'catch-all isolation rule first' => [self::baselineWithIsolation(['^/.*' => ['corp' => 'same-site'], '^/assets/' => ['corp' => 'cross-origin']]), self::SESSION, ['isolation.unreachable_rule']];

        // Session cookie
        yield 'sessions disabled' => [self::baseline(), null, []];
        yield 'session cookie not Secure' => [self::baseline(), array_replace(self::SESSION, ['cookie_secure' => false]), ['session_cookie.secure']];
        yield 'session cookie always Secure' => [self::baseline(), array_replace(self::SESSION, ['cookie_secure' => true]), []];
        yield 'session cookie not HttpOnly' => [self::baseline(), array_replace(self::SESSION, ['cookie_httponly' => false]), ['session_cookie.httponly']];
        yield 'session cookie SameSite=None' => [self::baseline(), array_replace(self::SESSION, ['cookie_samesite' => 'none']), ['session_cookie.samesite']];
        yield 'session cookie without SameSite' => [self::baseline(), array_replace(self::SESSION, ['cookie_samesite' => null]), ['session_cookie.samesite']];
        yield 'session cookie SameSite=Strict' => [self::baseline(), array_replace(self::SESSION, ['cookie_samesite' => 'strict']), []];
        yield 'session cookie without prefix' => [self::baseline(), array_replace(self::SESSION, ['name' => 'PHPSESSID']), ['session_cookie.prefix']];
        yield 'session cookie with the __Secure- prefix' => [self::baseline(), array_replace(self::SESSION, ['name' => '__Secure-SESSION']), []];
        yield 'session cookie left to PHP' => [self::baseline(), [], ['session_cookie.secure', 'session_cookie.httponly', 'session_cookie.samesite', 'session_cookie.prefix']];
        yield 'every cookie signed' => [self::baselineWith('signed_cookie', ['names' => ['*'], 'hash_algo' => 'sha256']), self::SESSION, ['session_cookie.signed']];
        yield 'session cookie signed by name' => [self::baselineWith('signed_cookie', ['names' => ['__Host-SESSION'], 'hash_algo' => 'sha256']), self::SESSION, ['session_cookie.signed']];
        yield 'other cookies signed' => [self::baselineWith('signed_cookie', ['names' => ['remember_me'], 'hash_algo' => 'sha256']), self::SESSION, []];
        yield 'every cookie signed without sessions' => [self::baselineWith('signed_cookie', ['names' => ['*'], 'hash_algo' => 'sha256']), null, []];

        // External redirects
        yield 'external_redirects not configured' => [self::baselineWithout('external_redirects'), self::SESSION, ['external_redirects.missing']];
        yield 'external redirects logged only' => [self::baselineWith('external_redirects', ['log' => true]), self::SESSION, ['external_redirects.log_only']];
        yield 'external redirects overridden' => [self::baselineWith('external_redirects', ['override' => 'home']), self::SESSION, []];
    }

    public function testFindingsAreSortedBySeverity(): void
    {
        $config = self::baseline();
        $config['csp']['enforce']['script-src'] = ['self', 'unsafe-inline', 'unsafe-eval'];
        $config['csp']['enforce']['base-uri'] = [];
        unset($config['forced_ssl']);

        self::assertSame(
            ['csp.unsafe_eval', 'hsts.missing', 'csp.unsafe_inline', 'csp.base_uri'],
            $this->check($config, self::SESSION)
        );
    }

    /**
     * The option is deprecated, so it is set on the processed configuration.
     */
    public function testXssProtection(): void
    {
        $config = (new Processor())->processConfiguration(new Configuration(), [self::baseline()]);
        $checker = new ConfigurationChecker();

        $findings = $checker->check($config + ['xss_protection' => ['enabled' => true, 'mode_block' => true, 'report_uri' => null]], self::SESSION);
        self::assertSame(['xss_protection.enabled'], self::ids($findings));

        self::assertSame([], $checker->check($config + ['xss_protection' => ['enabled' => false, 'mode_block' => false, 'report_uri' => null]], self::SESSION));
    }

    public function testTheSettingsOfPhpApplyToTheSessionOptionsLeftOut(): void
    {
        $iniGet = static function (string $name): string {
            return [
                'session.name' => '__Host-SID',
                'session.cookie_secure' => '1',
                'session.cookie_httponly' => 'On',
                'session.cookie_samesite' => 'Lax',
            ][$name];
        };

        self::assertSame([], self::ids((new ConfigurationChecker(\Closure::fromCallable($iniGet)))->check($this->process(self::baseline()), [])));
    }

    public function testMessages(): void
    {
        $config = self::baseline();
        $config['referrer_policy'] = ['enabled' => true];
        $config['clickjacking']['paths'] = ['^/.*' => 'DENY', '^/embed' => 'SAMEORIGIN', '^/widget' => 'ALLOW'];
        $config['csp']['enforce']['script-src-attr'] = ['unsafe-inline'];
        unset($config['forced_ssl']);
        $config['flexible_ssl'] = ['enabled' => true];

        $messages = [];
        foreach ($this->checker()->check($this->process($config), array_replace(self::SESSION, ['name' => 'PHPSESSID'])) as $finding) {
            $messages[$finding->getId()] = $finding->getMessage();
        }

        self::assertSame([
            'hsts.missing' => 'No Strict-Transport-Security header is sent: flexible_ssl keeps plain HTTP open, only forced_ssl sends this header.',
            'framing.unreachable_rule' => 'The clickjacking rule "^/.*" matches every path and comes first, so "^/embed", "^/widget" never apply.',
            'referrer_policy.weak' => 'The Referrer-Policy that applies is "no-referrer-when-downgrade": browsers apply the last policy of the list, and this one sends the full URL to other origins.',
            'csp.unsafe_inline' => 'script-src-attr in csp.enforce allows \'unsafe-inline\': unless the response carries a nonce or a hash, any injected inline script runs.',
            'session_cookie.prefix' => 'The name of the session cookie "PHPSESSID" has no __Host- prefix.',
        ], $messages);
    }

    /**
     * @dataProvider provideOpenFramingMessages
     *
     * @param array<string, mixed> $config
     */
    public function testOpenFramingMessages(array $config, string $message, string $recommendation): void
    {
        $findings = [];
        foreach ($this->checker()->check($this->process($config), self::SESSION) as $finding) {
            if ('framing.missing' === $finding->getId()) {
                $findings[] = [$finding->getLevel(), $finding->getMessage(), $finding->getRecommendation()];
            }
        }

        self::assertSame([[Finding::WARNING, $message, $recommendation]], $findings);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function provideOpenFramingMessages(): iterable
    {
        $withoutFrameAncestors = self::baseline();
        $withoutFrameAncestors['csp']['enforce']['frame-ancestors'] = [];

        yield 'only ALLOW rules' => [
            array_replace($withoutFrameAncestors, ['clickjacking' => ['paths' => ['^/embed' => 'ALLOW', '^/.*' => 'ALLOW']]]),
            'Any site can frame the pages: every clickjacking rule is set to ALLOW, which sends no X-Frame-Options header, and no enforced frame-ancestors directive is configured.',
            'Set the clickjacking path \'^/.*\' to DENY, after the paths that may be framed, or add frame-ancestors: [\'none\'] to csp.enforce.',
        ];

        yield 'frame-ancestors open to any site' => [
            self::baselineWithFrameAncestors(['self', '*', 'https:']),
            'Any site can frame the pages: frame-ancestors in csp.enforce allows *, https:, and browsers ignore X-Frame-Options when an enforced policy sets frame-ancestors.',
            'List the sites that may frame the pages in frame-ancestors, or set it to [\'none\'] or [\'self\'].',
        ];
    }

    public function testEveryCheckIsCovered(): void
    {
        $covered = ['xss_protection.enabled'];
        foreach (self::provideDeviations() as [, , $expected]) {
            $covered = array_merge($covered, $expected);
        }
        foreach (self::provideAllowFromDeviations() as [, $expected]) {
            $covered = array_merge($covered, $expected);
        }

        $covered = array_values(array_unique($covered));
        sort($covered);
        $checks = ConfigurationChecker::CHECKS;
        sort($checks);

        self::assertSame($checks, $covered);
    }

    /**
     * @param array<string, mixed>      $config
     * @param array<string, mixed>|null $session
     *
     * @return list<string>
     */
    private function check(array $config, ?array $session): array
    {
        return self::ids($this->checker()->check($this->process($config), $session));
    }

    private function checker(): ConfigurationChecker
    {
        return new ConfigurationChecker(static function (string $name) {
            return self::PHP_INI[$name] ?? false;
        });
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<mixed>
     */
    private function process(array $config): array
    {
        return (new Processor())->processConfiguration(new Configuration(), [$config]);
    }

    /**
     * @param list<Finding> $findings
     *
     * @return list<string>
     */
    private static function ids(array $findings): array
    {
        return array_map(static function (Finding $finding): string {
            return $finding->getId();
        }, $findings);
    }

    /**
     * The configuration recommended by the checks.
     *
     * @return array{
     *     forced_ssl: array<string, mixed>,
     *     content_type: array<string, mixed>,
     *     clickjacking: array{paths: array<string, string>},
     *     referrer_policy: array<string, mixed>,
     *     permissions_policy: array<string, mixed>,
     *     csp: array{enforce: array<string, list<string>>, report?: array<string, list<string>>},
     *     cross_origin_isolation: array<string, mixed>,
     *     external_redirects: array<string, mixed>,
     * }
     */
    private static function baseline(): array
    {
        return [
            'forced_ssl' => [
                'enabled' => true,
                'hsts_max_age' => 31536000,
                'hsts_subdomains' => true,
            ],
            'content_type' => [
                'nosniff' => true,
            ],
            'clickjacking' => [
                'paths' => ['^/.*' => 'DENY'],
            ],
            'referrer_policy' => [
                'enabled' => true,
                'policies' => ['no-referrer', 'strict-origin-when-cross-origin'],
            ],
            'permissions_policy' => [
                'enabled' => true,
                'policies' => ['camera' => [], 'microphone' => [], 'geolocation' => ['self']],
            ],
            'csp' => [
                'enforce' => [
                    'default-src' => ['none'],
                    'script-src' => ['self'],
                    'style-src' => ['self'],
                    'img-src' => ['self', 'data:'],
                    'base-uri' => ['none'],
                    'frame-ancestors' => ['none'],
                ],
            ],
            'cross_origin_isolation' => [
                'enabled' => true,
                'paths' => [
                    '^/assets/' => ['corp' => 'cross-origin'],
                    '^/.*' => ['corp' => 'same-site'],
                ],
            ],
            'external_redirects' => [
                'abort' => true,
                'allow_list' => ['example.com'],
            ],
        ];
    }

    /**
     * @param array<string, mixed> $section
     *
     * @return array<string, mixed>
     */
    private static function baselineWith(string $name, array $section): array
    {
        return array_replace(self::baseline(), [$name => $section]);
    }

    /**
     * @return array<string, mixed>
     */
    private static function baselineWithout(string $name): array
    {
        $config = self::baseline();
        unset($config[$name]);

        return $config;
    }

    /**
     * @param list<string> $sources
     *
     * @return array<string, mixed>
     */
    private static function baselineWithFrameAncestors(array $sources): array
    {
        $config = self::baseline();
        $config['csp']['enforce']['frame-ancestors'] = $sources;

        return $config;
    }

    /**
     * @param list<string> $sources
     *
     * @return array<string, mixed>
     */
    private static function baselineWithScripts(array $sources): array
    {
        $config = self::baseline();
        $config['csp']['enforce']['script-src'] = $sources;

        return $config;
    }

    /**
     * @param array<string, array<string, mixed>> $paths
     *
     * @return array<string, mixed>
     */
    private static function baselineWithIsolation(array $paths): array
    {
        return self::baselineWith('cross_origin_isolation', ['enabled' => true, 'paths' => $paths]);
    }
}
