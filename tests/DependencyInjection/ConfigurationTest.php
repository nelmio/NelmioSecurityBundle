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

namespace Nelmio\SecurityBundle\Tests\DependencyInjection;

use Nelmio\SecurityBundle\DependencyInjection\Configuration;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Yaml\Parser;

class ConfigurationTest extends TestCase
{
    public function testCspWithReportAndEnforceSubtrees(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  report:\n".
            "    script-src:\n".
            "      - 'self'\n".
            "  enforce:\n".
            "    script-src:\n".
            "      - 'self'"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['report']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertIsArray($config['csp']['report']['script-src']);
        $this->assertIsArray($config['csp']['enforce']['script-src']);
        $this->assertSame(['self'], $config['csp']['report']['script-src']);
        $this->assertSame(['self'], $config['csp']['enforce']['script-src']);
    }

    public function testReportUriScalar(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    report-uri: /csp/report\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertIsArray($config['csp']['enforce']['report-uri']);
        $this->assertSame(['/csp/report'], $config['csp']['enforce']['report-uri']);
    }

    public function testReportUriArray(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    report-uri:\n".
            "      - /csp/report\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertIsArray($config['csp']['enforce']['report-uri']);
        $this->assertSame(['/csp/report'], $config['csp']['enforce']['report-uri']);
    }

    public function testReportUriValidWithMultiple(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    report-uri:\n".
            "      - /csp/report1\n".
            "      - /csp/report2\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertIsArray($config['csp']['enforce']['report-uri']);
        $this->assertSame(['/csp/report1', '/csp/report2'], $config['csp']['enforce']['report-uri']);
    }

    public function testCspWithLevel2(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  report:\n".
            "    script-src:\n".
            "      - 'self'\n".
            "    upgrade-insecure-requests: true\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['report']);
        $this->assertIsArray($config['csp']['report']['script-src']);
        $this->assertSame(['self'], $config['csp']['report']['script-src']);
        $this->assertTrue($config['csp']['report']['upgrade-insecure-requests']);
        $this->assertFalse($config['csp']['report']['block-all-mixed-content']);
    }

    public function testCspWithLevel3Directives(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    script-src-elem:\n".
            "      - 'self'\n".
            "    script-src-attr: ['none']\n".
            "    style-src-elem: ['self']\n".
            "    style-src-attr: ['none']\n".
            "    require-trusted-types-for: ['script']\n".
            "    trusted-types: ['default', 'allow-duplicates']\n".
            "    fenced-frame-src: ['none']\n".
            "    webrtc: ['block']\n".
            "    sandbox:\n".
            "      - allow-scripts\n".
            "      - allow-forms\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertSame(['self'], $config['csp']['enforce']['script-src-elem']);
        $this->assertSame(['none'], $config['csp']['enforce']['script-src-attr']);
        $this->assertSame(['self'], $config['csp']['enforce']['style-src-elem']);
        $this->assertSame(['none'], $config['csp']['enforce']['style-src-attr']);
        $this->assertSame(['script'], $config['csp']['enforce']['require-trusted-types-for']);
        $this->assertSame(['default', 'allow-duplicates'], $config['csp']['enforce']['trusted-types']);
        $this->assertSame(['none'], $config['csp']['enforce']['fenced-frame-src']);
        $this->assertSame(['block'], $config['csp']['enforce']['webrtc']);
        $this->assertSame(['allow-scripts', 'allow-forms'], $config['csp']['enforce']['sandbox']);
    }

    public function testCspSandboxDefaultsToFalse(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    default-src: ['self']\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertFalse($config['csp']['enforce']['sandbox']);
    }

    public function testCspSandboxAcceptsBoolean(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    sandbox: true\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertTrue($config['csp']['enforce']['sandbox']);
    }

    public function testCspSandboxRejectsInvalidValue(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageMatches('/The "sandbox" directive must be a boolean or a list of sandbox tokens/');

        $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    sandbox: allow-scripts\n"
        );
    }

    /**
     * @group legacy
     */
    /**
     * @dataProvider provideValidDirectiveValues
     *
     * @param list<string> $values
     */
    public function testCspAcceptsValidDirectiveValues(string $directive, array $values): void
    {
        $config = $this->processYaml(['csp' => ['enforce' => [$directive => $values], 'report' => [$directive => $values]]]);

        $csp = $config['csp'];
        self::assertIsArray($csp);
        foreach (['enforce', 'report'] as $kind) {
            self::assertIsArray($csp[$kind]);
            $this->assertSame($values, $csp[$kind][$directive]);
        }
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function provideValidDirectiveValues(): array
    {
        return [
            'sandbox tokens' => ['sandbox', ['allow-scripts', 'allow-forms', 'allow-top-navigation-by-user-activation']],
            'sandbox without token' => ['sandbox', []],
            'require-trusted-types-for' => ['require-trusted-types-for', ['script']],
            'require-trusted-types-for, quoted' => ['require-trusted-types-for', ["'script'"]],
            'webrtc allow' => ['webrtc', ['allow']],
            'webrtc block, quoted' => ['webrtc', ["'block'"]],
            'webrtc left empty' => ['webrtc', []],
            'trusted-types policy names' => ['trusted-types', ['default', 'my-policy', 'dompurify#2', 'a.b/c@d=e%f_g']],
            'trusted-types keywords' => ['trusted-types', ['default', 'allow-duplicates']],
            'trusted-types quoted keywords' => ['trusted-types', ["'none'"]],
            'trusted-types wildcard' => ['trusted-types', ['*', "'allow-duplicates'"]],
            'trusted-types none' => ['trusted-types', ['none']],
        ];
    }

    /**
     * Browsers silently ignore an invalid value, or the whole directive.
     *
     * @dataProvider provideInvalidDirectiveValues
     *
     * @param list<mixed> $values
     */
    public function testCspRejectsInvalidDirectiveValues(string $expectedMessage, string $kind, string $directive, array $values): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($expectedMessage);

        $this->processYaml(['csp' => [$kind => [$directive => $values]]]);
    }

    /**
     * @return array<string, array{string, string, string, list<mixed>}>
     */
    public static function provideInvalidDirectiveValues(): array
    {
        return [
            'sandbox token without the allow- prefix' => ['Invalid configuration for path "nelmio_security.csp.enforce.sandbox": Invalid sandbox token "scripts"', 'enforce', 'sandbox', ['allow-forms', 'scripts']],
            'quoted sandbox token' => ['Invalid sandbox token "\'allow-scripts\'"', 'enforce', 'sandbox', ["'allow-scripts'"]],
            'sandbox tokens in one string' => ['Invalid sandbox token "allow-scripts allow-forms"', 'report', 'sandbox', ['allow-scripts allow-forms']],
            'sandbox token in uppercase' => ['Invalid sandbox token "ALLOW-SCRIPTS"', 'enforce', 'sandbox', ['ALLOW-SCRIPTS']],
            'sandbox token with a trailing line feed' => ['Invalid sandbox token', 'enforce', 'sandbox', ["allow-scripts\n"]],
            'require-trusted-types-for with an unknown value' => ['Invalid configuration for path "nelmio_security.csp.enforce.require-trusted-types-for": Invalid value "style" for the "require-trusted-types-for" directive: its only valid value is "script".', 'enforce', 'require-trusted-types-for', ['style']],
            'require-trusted-types-for with an extra value' => ['Invalid value "script style" for the "require-trusted-types-for" directive', 'report', 'require-trusted-types-for', ['script', 'style']],
            'webrtc with an unknown value' => ['Invalid configuration for path "nelmio_security.csp.report.webrtc": Invalid value "deny" for the "webrtc" directive: it takes a single value, either "allow" or "block".', 'report', 'webrtc', ['deny']],
            'webrtc with two values' => ['Invalid value "allow block" for the "webrtc" directive', 'enforce', 'webrtc', ['allow', 'block']],
            'trusted-types policy name with a space' => ['Invalid value "my policy" for the "trusted-types" directive: a policy name only holds letters, digits and "-#=_/@.%", the other valid values are "*", "none" and "allow-duplicates".', 'enforce', 'trusted-types', ['default', 'my policy']],
            'trusted-types with a source keyword' => ['Invalid value "\'self\'" for the "trusted-types" directive', 'enforce', 'trusted-types', ["'self'"]],
            'trusted-types with a quoted policy name' => ['Invalid value "\'default\'" for the "trusted-types" directive', 'report', 'trusted-types', ["'default'"]],
            'trusted-types with a separator' => ['Invalid value "default;" for the "trusted-types" directive', 'enforce', 'trusted-types', ['default;']],
            'trusted-types with a value that is not a string' => ['The values of the "trusted-types" directive must be strings, got integer.', 'enforce', 'trusted-types', [12]],
        ];
    }

    public function testBrowserAdaptiveArray(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  report:\n".
            "    script-src:\n".
            "      - 'self'\n".
            "    browser_adaptive:\n".
            "      enabled: true\n".
            "      parser: service_name\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['report']);
        $this->assertSame(['self'], $config['csp']['report']['script-src']);
        $this->assertIsArray($config['csp']['report']['script-src']);
        $this->assertIsArray($config['csp']['report']['browser_adaptive']);
        $this->assertTrue($config['csp']['report']['browser_adaptive']['enabled']);
        $this->assertSame('service_name', $config['csp']['report']['browser_adaptive']['parser']);
    }

    /**
     * The option is deprecated whatever its value: it will be rejected once removed in 4.0.
     *
     * @group legacy
     *
     * @dataProvider provideBrowserAdaptiveConfig
     */
    public function testBrowserAdaptiveIsDeprecated(string $expectedPath, string $config): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The "%s" option is deprecated and will be removed in 4.0: browsers ignore the CSP directives they do not support.', $expectedPath),
        ], $deprecations);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideBrowserAdaptiveConfig(): array
    {
        return [
            'enabled in enforce' => [
                'nelmio_security.csp.enforce.browser_adaptive',
                "csp:\n".
                "  enforce:\n".
                "    browser_adaptive:\n".
                "      enabled: true\n",
            ],
            'disabled in report' => [
                'nelmio_security.csp.report.browser_adaptive',
                "csp:\n".
                "  report:\n".
                "    browser_adaptive:\n".
                "      enabled: false\n",
            ],
        ];
    }

    /**
     * @group legacy
     *
     * @dataProvider provideDeprecatedDirectiveConfig
     */
    public function testObsoleteDirectivesAreDeprecated(string $expectedMessage, string $config): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame([$expectedMessage], $deprecations);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideDeprecatedDirectiveConfig(): array
    {
        return [
            'plugin-types in enforce' => [
                'Since nelmio/security-bundle 3.10.0: The "nelmio_security.csp.enforce.plugin-types" option is deprecated and will be removed in 4.0: it was removed from the Content Security Policy specification and browsers ignore it, use "object-src" to restrict plugins.',
                "csp:\n".
                "  enforce:\n".
                "    plugin-types: ['application/pdf']\n",
            ],
            'prefetch-src in report' => [
                'Since nelmio/security-bundle 3.10.0: The "nelmio_security.csp.report.prefetch-src" option is deprecated and will be removed in 4.0: it was removed from the Content Security Policy specification before browsers implemented it.',
                "csp:\n".
                "  report:\n".
                "    prefetch-src: ['self']\n",
            ],
            'block-all-mixed-content in enforce' => [
                'Since nelmio/security-bundle 3.10.0: The "nelmio_security.csp.enforce.block-all-mixed-content" option is deprecated and will be removed in 4.0: it is obsolete and browsers block or upgrade mixed content on their own, use "upgrade-insecure-requests".',
                "csp:\n".
                "  enforce:\n".
                "    block-all-mixed-content: true\n",
            ],
        ];
    }

    /**
     * The option is deprecated whatever its value: it will be rejected once removed in 4.0.
     *
     * @group legacy
     *
     * @dataProvider provideCompatHeadersConfig
     */
    public function testCompatHeadersIsDeprecated(string $config): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "nelmio_security.csp.compat_headers" option is deprecated and will be removed in 4.0, which will no longer send the "X-Content-Security-Policy" header: only Internet Explorer 10 and 11, and Firefox before version 23, read it.',
        ], $deprecations);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideCompatHeadersConfig(): array
    {
        return [
            'enabled' => ["csp:\n  compat_headers: true\n"],
            'disabled' => ["csp:\n  compat_headers: false\n"],
        ];
    }

    public function testCompatHeadersAreStillSentByDefaultWithoutDeprecation(): void
    {
        $config = [];
        $deprecations = $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration("csp: ~\n");
        });

        $this->assertSame([], $deprecations);
        $this->assertIsArray($config['csp']);
        $this->assertTrue($config['csp']['compat_headers']);
    }

    /**
     * 4.0 refuses these values at boot: an application that only sets them, and never uses both nonces
     * or receives a report holding unknown fields, would get no runtime deprecation.
     *
     * @dataProvider providePre40Values
     */
    public function testSettingAPre40ValueIsDeprecated(string $config, string $deprecation): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame(['Since nelmio/security-bundle 3.10.0: '.$deprecation], $deprecations);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function providePre40Values(): iterable
    {
        yield 'shared nonce' => [
            "csp:\n  nonce:\n    shared: true\n",
            'Setting the "nelmio_security.csp.nonce.shared" option to true is deprecated and will not be accepted anymore in 4.0, where scripts and styles always get distinct nonces: remove the option, which keeps the shared nonce until 4.0, or set it to false.',
        ];
        yield 'reports kept as sent' => [
            "csp:\n  report_endpoint:\n    known_fields_only: false\n",
            'Setting the "nelmio_security.csp.report_endpoint.known_fields_only" option to false is deprecated and will not be accepted anymore in 4.0, where a report always keeps only the fields the specification defines: remove the option, which keeps the reports as sent until 4.0, or set it to true.',
        ];
    }

    /**
     * @dataProvider provideConfigsWithoutPre40Value
     */
    public function testLeavingOutOrSettingThe40ValueIsNotDeprecated(string $config): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame([], $deprecations);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideConfigsWithoutPre40Value(): iterable
    {
        yield 'defaults' => ["csp: ~\n"];
        yield 'nonce without shared' => ["csp:\n  nonce: ~\n"];
        yield 'distinct nonces' => ["csp:\n  nonce:\n    shared: false\n"];
        yield 'report endpoint without known_fields_only' => ["csp:\n  report_endpoint:\n    log_level: info\n"];
        yield 'known fields only' => ["csp:\n  report_endpoint:\n    known_fields_only: true\n"];
    }

    public function testCspNonceRequestHeadersDefaultToNone(): void
    {
        $config = $this->processYamlConfiguration("csp: ~\n");

        $this->assertIsArray($config['csp']);
        $this->assertSame(['shared' => true, 'request_headers' => ['script' => null, 'style' => null]], $config['csp']['nonce']);
    }

    public function testCspNonceRequestHeaders(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  nonce:\n".
            "    shared: false\n".
            "    request_headers:\n".
            "      script: X-CSP-Script-Nonce\n".
            "      style: X-CSP-Style-Nonce\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertSame(['shared' => false, 'request_headers' => ['script' => 'X-CSP-Script-Nonce', 'style' => 'X-CSP-Style-Nonce']], $config['csp']['nonce']);
    }

    /**
     * @dataProvider provideNonceRequestHeaders
     *
     * @param array{script?: string, style?: string} $requestHeaders
     */
    public function testCspNonceRequestHeadersNeedDistinctNonces(array $requestHeaders): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('The nonce request headers need distinct nonces for scripts and styles: set "shared" to false.');

        $this->processYaml([
            'csp' => [
                'nonce' => [
                    'request_headers' => $requestHeaders,
                ],
            ],
        ]);
    }

    /**
     * @return iterable<string, array{array{script?: string, style?: string}}>
     */
    public static function provideNonceRequestHeaders(): iterable
    {
        yield 'script header' => [['script' => 'X-CSP-Script-Nonce']];
        yield 'style header' => [['style' => 'X-CSP-Style-Nonce']];
        yield 'both headers' => [['script' => 'X-CSP-Script-Nonce', 'style' => 'X-CSP-Style-Nonce']];
    }

    /**
     * @dataProvider provideSameHeaderNames
     */
    public function testCspNonceRequestHeadersMustDiffer(string $scriptHeader, string $styleHeader): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Scripts and styles have distinct nonces: give them two distinct request headers.');

        $this->processYaml([
            'csp' => [
                'nonce' => [
                    'request_headers' => ['script' => $scriptHeader, 'style' => $styleHeader],
                ],
            ],
        ]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideSameHeaderNames(): iterable
    {
        yield 'same case' => ['X-CSP-Nonce', 'X-CSP-Nonce'];
        yield 'different case' => ['X-CSP-Nonce', 'x-csp-nonce'];
    }

    /**
     * @dataProvider provideInvalidHeaderNames
     */
    public function testCspNonceRequestHeaderMustBeAHeaderName(string $usage, string $headerName): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('is not a valid HTTP header name.');

        $this->processYaml([
            'csp' => [
                'nonce' => [
                    'request_headers' => [$usage => $headerName],
                ],
            ],
        ]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideInvalidHeaderNames(): iterable
    {
        foreach (['script', 'style'] as $usage) {
            yield $usage.': empty' => [$usage, ''];
            yield $usage.': a space' => [$usage, 'X CSP Nonce'];
            yield $usage.': a colon' => [$usage, 'X-CSP-Nonce:'];
            yield $usage.': a trailing new line' => [$usage, "X-CSP-Nonce\n"];
        }
    }

    public function testNoDeprecationWithoutBrowserAdaptive(): void
    {
        $deprecations = $this->collectDeprecations(function (): void {
            $this->processYamlConfiguration(
                "csp:\n".
                "  enforce:\n".
                "    default-src: ['self']\n".
                "  report:\n".
                "    script-src: ['self']\n"
            );
        });

        $this->assertSame([], $deprecations);
    }

    public function testReferrerPolicy(): void
    {
        $config = $this->processYamlConfiguration(
            "referrer_policy:\n".
            "  enabled: true\n".
            "  policies:\n".
            "    - 'no-referrer'\n".
            "    - 'no-referrer-when-downgrade'\n".
            "    - 'same-origin'\n".
            "    - 'origin'\n".
            "    - 'strict-origin'\n".
            "    - 'origin-when-cross-origin'\n".
            "    - 'strict-origin-when-cross-origin'\n".
            "    - 'unsafe-url'\n".
            "    - ''\n"
        );

        $this->assertIsArray($config['referrer_policy']);
        $this->assertIsArray($config['referrer_policy']['policies']);
        $this->assertSame([
            'no-referrer',
            'no-referrer-when-downgrade',
            'same-origin',
            'origin',
            'strict-origin',
            'origin-when-cross-origin',
            'strict-origin-when-cross-origin',
            'unsafe-url',
            '',
        ], $config['referrer_policy']['policies']);
    }

    public function testCrossOriginIsolation(): void
    {
        $config = $this->processYamlConfiguration(
            "cross_origin_isolation:\n".
            "  enabled: true\n".
            "  paths:\n".
            "    '^/admin':\n".
            "      coep: credentialless\n".
            "      coop: same-origin-allow-popups\n".
            "      corp: same-origin\n".
            "    '^/.*':\n".
            "      coep: unsafe-none\n".
            "      coop: unsafe-none\n".
            "      corp: same-site\n"
        );

        $this->assertIsArray($config['cross_origin_isolation']);
        $this->assertIsArray($config['cross_origin_isolation']['paths']);
        $this->assertSame([
            '^/admin' => [
                'coep' => 'credentialless',
                'coop' => 'same-origin-allow-popups',
                'corp' => 'same-origin',
                'report_only' => false,
                'report_to' => null,
            ],
            '^/.*' => [
                'coep' => 'unsafe-none',
                'coop' => 'unsafe-none',
                'corp' => 'same-site',
                'report_only' => false,
                'report_to' => null,
            ],
        ], $config['cross_origin_isolation']['paths']);
    }

    public function testCrossOriginIsolationDisabled(): void
    {
        $config = $this->processYamlConfiguration(
            "cross_origin_isolation:\n".
            "  enabled: false\n"
        );

        $this->assertIsArray($config['cross_origin_isolation']);
        $this->assertFalse($config['cross_origin_isolation']['enabled']);
    }

    public function testCrossOriginIsolationWithEmptyPaths(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('The path "nelmio_security.cross_origin_isolation.paths" should have at least 1 element(s) defined.');

        $this->processYamlConfiguration(
            "cross_origin_isolation:\n".
            "  enabled: true\n".
            "  paths: {}\n"
        );
    }

    public function testReportingEndpoints(): void
    {
        $config = $this->processYamlConfiguration(
            "reporting_endpoints:\n".
            "  csp-endpoint: /csp/report\n".
            "  default: 'https://reports.example.org/?a=1'\n"
        );

        $this->assertSame(['csp-endpoint' => '/csp/report', 'default' => 'https://reports.example.org/?a=1'], $config['reporting_endpoints']);
    }

    public function testReportingEndpointsDefaultToNone(): void
    {
        $config = $this->processYamlConfiguration('csp: ~');

        $this->assertSame([], $config['reporting_endpoints']);
    }

    /**
     * @dataProvider provideInvalidReportingEndpoints
     */
    public function testInvalidReportingEndpoints(string $expectedMessage, string $config): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($expectedMessage);

        $this->processYamlConfiguration($config);
    }

    public static function provideInvalidReportingEndpoints(): array
    {
        return [
            'uppercase name' => ['Invalid reporting endpoint name "CSP"', "reporting_endpoints:\n  CSP: /csp/report\n"],
            'name with a space' => ['Invalid reporting endpoint name "csp endpoint"', "reporting_endpoints:\n  'csp endpoint': /csp/report\n"],
            'name starting with a digit' => ['Invalid reporting endpoint name "1csp"', "reporting_endpoints:\n  1csp: /csp/report\n"],
            'empty URL' => ['Invalid URL for the reporting endpoint "csp"', "reporting_endpoints:\n  csp: ''\n"],
            'URL with a space' => ['Invalid URL for the reporting endpoint "csp"', "reporting_endpoints:\n  csp: '/csp report'\n"],
            'URL with a line feed' => ['Invalid URL for the reporting endpoint "csp"', "reporting_endpoints:\n  csp: \"/csp\\nreport\"\n"],
            'CSP reports to an undeclared endpoint' => [
                'The reporting endpoint "other" set at "nelmio_security.csp.enforce.report-to" is not declared in "nelmio_security.reporting_endpoints". Declared endpoints: "csp-endpoint".',
                "reporting_endpoints:\n  csp-endpoint: /csp/report\ncsp:\n  enforce:\n    report-to: other\n",
            ],
            'report-only CSP reports to an undeclared endpoint' => [
                'set at "nelmio_security.csp.report.report-to"',
                "reporting_endpoints:\n  csp-endpoint: /csp/report\ncsp:\n  report:\n    report-to: other\n",
            ],
            'cross-origin isolation reports to an undeclared endpoint' => [
                'The reporting endpoint "coi" set at "nelmio_security.cross_origin_isolation.paths.^/admin.report_to" is not declared',
                "reporting_endpoints:\n  csp-endpoint: /csp/report\ncross_origin_isolation:\n  enabled: true\n  paths:\n    '^/admin':\n      coep: require-corp\n      report_to: coi\n",
            ],
        ];
    }

    public function testReportToIsNotCheckedWithoutReportingEndpoints(): void
    {
        $config = $this->processYamlConfiguration(
            "csp:\n".
            "  enforce:\n".
            "    report-to: sent-by-the-application\n".
            "cross_origin_isolation:\n".
            "  enabled: true\n".
            "  paths:\n".
            "    '^/admin':\n".
            "      coep: require-corp\n".
            "      report_to: sent-by-the-application\n"
        );

        $this->assertSame('sent-by-the-application', $this->getCspValue($config, 'enforce', 'report-to'));
        $this->assertSame([], $this->getCspValue($config, 'enforce', 'report-uri'));
    }

    public function testReportUriFallsBackToTheReportingEndpoint(): void
    {
        $config = $this->processYamlConfiguration(
            "reporting_endpoints:\n".
            "  csp-endpoint: /csp/report\n".
            "  coi-endpoint: /coi/report\n".
            "csp:\n".
            "  enforce:\n".
            "    report-to: csp-endpoint\n".
            "  report:\n".
            "    report-to: csp-endpoint\n".
            "    report-uri: /legacy/report\n".
            "cross_origin_isolation:\n".
            "  enabled: true\n".
            "  paths:\n".
            "    '^/admin':\n".
            "      coep: require-corp\n".
            "      report_to: coi-endpoint\n"
        );

        $this->assertSame(['/csp/report'], $this->getCspValue($config, 'enforce', 'report-uri'));
        $this->assertSame(['/legacy/report'], $this->getCspValue($config, 'report', 'report-uri'));
    }

    public function testNoReportUriWithoutReportTo(): void
    {
        $config = $this->processYamlConfiguration(
            "reporting_endpoints:\n".
            "  csp-endpoint: /csp/report\n".
            "csp:\n".
            "  enforce:\n".
            "    default-src: [self]\n"
        );

        $this->assertSame([], $this->getCspValue($config, 'enforce', 'report-uri'));
    }

    public function testReferrerPolicyInvalid(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->processYamlConfiguration(
            "referrer_policy:\n".
            "  enabled: true\n".
            "  policies:\n".
            "    - 'no-referrer'\n".
            "    - 'foo'\n"
        );
    }

    /**
     * @group legacy
     */
    public function testLegacyXssProtection(): void
    {
        $config = $this->processYamlConfiguration(
            "xss_protection:\n".
            "  enabled: true\n".
            "  mode_block: true\n".
            "  report_uri: https://report.com/endpoint\n"
        );

        $this->assertIsArray($config['xss_protection']);
        $this->assertTrue($config['xss_protection']['enabled']);
        $this->assertTrue($config['xss_protection']['mode_block']);
        $this->assertSame('https://report.com/endpoint', $config['xss_protection']['report_uri']);
    }

    public function testPermissionsPolicyWithValidConfiguration(): void
    {
        $config = $this->processYamlConfiguration(
            "permissions_policy:\n".
            "  enabled: true\n".
            "  policies:\n".
            "    camera: ['self']\n".
            "    microphone: []\n".
            "    geolocation: ['*']\n".
            "    encrypted_media: ['self', 'https://trusted-cdn.com']\n".
            "    usb: []\n"
        );

        $this->assertIsArray($config['permissions_policy']);
        $this->assertArrayHasKey('policies', $config['permissions_policy']);
        $this->assertTrue($config['permissions_policy']['enabled']);
        $this->assertIsArray($config['permissions_policy']['policies']);

        /** @var array{camera: string[], microphone: string[], geolocation: string[], encrypted_media: string[], usb: string[]} $policies */
        $policies = $config['permissions_policy']['policies'];
        $this->assertSame(['self'], $policies['camera']);
        $this->assertSame([], $policies['microphone']);
        $this->assertSame(['*'], $policies['geolocation']);
        $this->assertSame(['self', 'https://trusted-cdn.com'], $policies['encrypted_media']);
        $this->assertSame([], $policies['usb']);
    }

    /**
     * The option is deprecated whatever its value: it will be rejected once removed in 4.0.
     *
     * @group legacy
     *
     * @dataProvider provideInterestCohortConfig
     */
    public function testInterestCohortIsDeprecated(string $config): void
    {
        $deprecations = $this->collectDeprecations(function () use ($config): void {
            $this->processYamlConfiguration($config);
        });

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "nelmio_security.permissions_policy.policies.interest_cohort" option is deprecated and will be removed in 4.0: it controlled FLoC, an experiment Chrome ended in 2021, and browsers now report it as an unrecognized feature.',
        ], $deprecations);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideInterestCohortConfig(): array
    {
        return [
            'disabled' => ["permissions_policy:\n  policies:\n    interest_cohort: []\n"],
            'default allowlist' => ["permissions_policy:\n  policies:\n    interest_cohort: default\n"],
        ];
    }

    /**
     * The options are deprecated whatever their value: they will be rejected once removed in 4.0.
     *
     * @group legacy
     *
     * @dataProvider providePrivacySandboxPolicies
     */
    public function testPrivacySandboxPoliciesAreDeprecated(string $option, string $value, string $reason): void
    {
        $deprecations = $this->collectDeprecations(function () use ($option, $value): void {
            $this->processYamlConfiguration("permissions_policy:\n  policies:\n    $option: $value\n");
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The "nelmio_security.permissions_policy.policies.%s" option is deprecated and will be removed in 4.0: %s.', $option, $reason),
        ], $deprecations);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function providePrivacySandboxPolicies(): iterable
    {
        $topics = 'it controls the Topics API, which Google retired with the other Privacy Sandbox APIs: Chrome is removing it, and the other browsers never implemented it';
        $attribution = 'it controls the Attribution Reporting API, which Google retired with the other Privacy Sandbox APIs: Chrome is removing it, and the other browsers never implemented it';

        yield 'browsing_topics disabled' => ['browsing_topics', '[]', $topics];
        yield 'browsing_topics default allowlist' => ['browsing_topics', 'default', $topics];
        yield 'attribution_reporting disabled' => ['attribution_reporting', '[]', $attribution];
        yield 'attribution_reporting default allowlist' => ['attribution_reporting', 'default', $attribution];
    }

    /**
     * Up to 3.9, `report-to: true` sent the directive without a value. It still does, with a deprecation.
     *
     * @group legacy
     *
     * @dataProvider provideReportOrEnforce
     */
    public function testReportToSetToTrueIsDeprecated(string $kind): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use ($kind, &$config): void {
            $config = $this->processYamlConfiguration("csp:\n  $kind:\n    report-to: true\n");
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: Setting the "nelmio_security.csp.%s.report-to" option to true, which sends the directive without a value, is deprecated and will not be accepted anymore in 4.0: set it to the name of a reporting endpoint.', $kind),
        ], $deprecations);
        $this->assertIsArray($config);
        $this->assertTrue($this->getCspValue($config, $kind, 'report-to'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideReportOrEnforce(): array
    {
        return [
            'report' => ['report'],
            'enforce' => ['enforce'],
        ];
    }

    /**
     * A ";" starts another directive and a "," another policy. Such a value is still accepted, with a deprecation.
     *
     * @group legacy
     *
     * @dataProvider provideDirectiveValuesWithASeparator
     */
    public function testDirectiveValueWithASeparatorIsDeprecated(string $directive, string $yamlValue): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use ($directive, $yamlValue, &$config): void {
            $config = $this->processYamlConfiguration("csp:\n  enforce:\n    $directive: $yamlValue\n");
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: A ";", a "," or a line break in a value of the "nelmio_security.csp.enforce.%s" option is deprecated and will not be accepted anymore in 4.0: ";" starts another directive and "," another policy. Set each directive on its own, and percent-encode these characters in a URL.', $directive),
        ], $deprecations);
        $this->assertIsArray($config);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideDirectiveValuesWithASeparator(): array
    {
        return [
            'source list, another directive' => ['img-src', '["self", "https://tenant.example; script-src *"]'],
            'source list, another policy' => ['script-src', '["self, default-src *"]'],
            'source list, line break' => ['default-src', '["self\\nhttps://tenant.example"]'],
            'report-uri' => ['report-uri', '"/csp/report?a=1;b=2"'],
            'report-uri list' => ['report-uri', '["/csp/report", "/csp/other,report"]'],
            'report-to' => ['report-to', '"csp-endpoint; script-src *"'],
        ];
    }

    public function testDirectiveValuesWithoutSeparatorAreNotDeprecated(): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration(
                "csp:\n".
                "  enforce:\n".
                "    default-src: ['self']\n".
                "    script-src: ['self', 'https://cdn.example.com:443/js/', 'data:', 'wss://*.example.com']\n".
                "    report-uri: ['/csp/report?a=1%3Bb=2%2Cc', 'https://report.example.com/csp?a=b&c=d']\n".
                "    report-to: csp-endpoint\n".
                "    sandbox: [allow-scripts]\n".
                "    upgrade-insecure-requests: true\n"
            );
        });

        $this->assertSame([], $deprecations);
        $this->assertIsArray($config);
        $this->assertSame(['self', 'https://cdn.example.com:443/js/', 'data:', 'wss://*.example.com'], $this->getCspValue($config, 'enforce', 'script-src'));
    }

    /**
     * The name is sent between double quotes: a quote would end it, and what follows would be read as
     * another parameter of the header. Such a name is still accepted, with a deprecation.
     *
     * @group legacy
     *
     * @dataProvider provideCrossOriginReportToNamesThatBreakTheHeader
     */
    public function testCrossOriginReportToNameThatBreaksTheHeaderIsDeprecated(string $yamlName, string $reportedName): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use ($yamlName, &$config): void {
            $config = $this->processYamlConfiguration(
                "cross_origin_isolation:\n".
                "  enabled: true\n".
                "  paths:\n".
                "    '^/':\n".
                "      coop: same-origin\n".
                "      report_to: $yamlName\n"
            );
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The value %s of a "nelmio_security.cross_origin_isolation.paths.*.report_to" option is deprecated and will not be accepted anymore in 4.0: the name of a reporting endpoint only holds printable ASCII characters, without space, quote or backslash.', $reportedName),
        ], $deprecations);
        $this->assertIsArray($config);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideCrossOriginReportToNamesThatBreakTheHeader(): array
    {
        return [
            'quote' => ['\'coop", x="y\'', '"coop\", x=\"y"'],
            'space' => ["'my endpoint'", '"my endpoint"'],
            'backslash' => ["'coop\\'", '"coop\\\\"'],
            'line break' => ['"coop\\nendpoint"', '"coop\\nendpoint"'],
            // a block scalar ends with a line break
            'trailing line break' => ['"coop\\n"', '"coop\\n"'],
            // the name is shown as written
            'slash' => ["'csp/coop endpoint'", '"csp/coop endpoint"'],
            'empty' => ["''", '""'],
        ];
    }

    public function testCrossOriginReportToNameIsNotDeprecated(): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration(
                "cross_origin_isolation:\n".
                "  enabled: true\n".
                "  paths:\n".
                "    '^/admin':\n".
                "      coop: same-origin\n".
                "      report_to: coop-endpoint\n".
                "    '^/app':\n".
                "      coep: require-corp\n".
                "      report_to: Default_Group.1\n".
                "    '^/':\n".
                "      corp: same-origin\n"
            );
        });

        $this->assertSame([], $deprecations);
        $this->assertIsArray($config);
        $this->assertIsArray($config['cross_origin_isolation']);
        $this->assertIsArray($config['cross_origin_isolation']['paths']);
        $this->assertSame(
            ['^/admin' => 'coop-endpoint', '^/app' => 'Default_Group.1', '^/' => null],
            array_map(static fn ($options) => \is_array($options) ? $options['report_to'] : false, $config['cross_origin_isolation']['paths'])
        );
    }

    public function testReportToSetToAnEndpointNameIsNotDeprecated(): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration("csp:\n  enforce:\n    report-to: csp-endpoint\n");
        });

        $this->assertSame([], $deprecations);
        $this->assertIsArray($config);
        $this->assertSame('csp-endpoint', $this->getCspValue($config, 'enforce', 'report-to'));
    }

    public function testOtherPermissionsPoliciesAreNotDeprecated(): void
    {
        $deprecations = $this->collectDeprecations(function (): void {
            $this->processYamlConfiguration(
                "permissions_policy:\n".
                "  policies:\n".
                "    storage_access: []\n".
                "    camera: []\n"
            );
        });

        $this->assertSame([], $deprecations);
    }

    public function testPermissionsPolicyWithEmptyPolicies(): void
    {
        $config = $this->processYamlConfiguration(
            "permissions_policy:\n".
            "  enabled: true\n".
            "  policies: {}\n"
        );

        $this->assertIsArray($config['permissions_policy']);
        $this->assertTrue($config['permissions_policy']['enabled']);
        $this->assertIsArray($config['permissions_policy']['policies']);
    }

    public function testPermissionsPolicyWithInvalidValue(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Possible header values are *, self, src or a valid url starting with https://');

        $this->processYamlConfiguration(
            "permissions_policy:\n".
            "  enabled: true\n".
            "  policies:\n".
            "    camera: ['invalid-value']\n"
        );
    }

    /**
     * Up to 3.9, an allowlist was accepted as soon as one of its values was valid. It still is, with a deprecation.
     *
     * @group legacy
     *
     * @dataProvider provideAllowlistsWithAnInvalidValue
     */
    public function testPermissionsPolicyWithAnInvalidValueNextToAValidOneIsDeprecated(string $yamlAllowlist, string $reportedValue): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use ($yamlAllowlist, &$config): void {
            $config = $this->processYamlConfiguration(
                "permissions_policy:\n".
                "  enabled: true\n".
                "  policies:\n".
                "    camera: $yamlAllowlist\n"
            );
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The value %s of the "nelmio_security.permissions_policy.policies.camera" option is deprecated and will not be accepted anymore in 4.0: each value of an allowlist must be "*", "self", "src" or an origin starting with "http://" or "https://", without space, quote or backslash.', $reportedValue),
        ], $deprecations);
        $this->assertIsArray($config);
        $this->assertIsArray($config['permissions_policy']);
        $this->assertIsArray($config['permissions_policy']['policies']);
        $this->assertIsArray($config['permissions_policy']['policies']['camera']);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideAllowlistsWithAnInvalidValue(): array
    {
        return [
            'unknown keyword after a valid value' => ["['self', 'invalid-value']", '"invalid-value"'],
            'host without scheme after a valid value' => ["['https://example.com', 'example.org']", '"example.org"'],
            'integer after a valid value' => ["['self', 123]", '123'],
            'origin closing its quotes' => ['[\'https://example.com", geolocation=(*), usb=("\']', '"https://example.com\", geolocation=(*), usb=(\""'],
            'origin with a space' => ["['https://example.com https://example.org']", '"https://example.com https://example.org"'],
            'origin with a backslash' => ["['self', 'https://example.com\\']", '"https://example.com\\\\"'],
        ];
    }

    public function testPermissionsPolicyWithValidAllowlistsIsNotDeprecated(): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration(
                "permissions_policy:\n".
                "  enabled: true\n".
                "  policies:\n".
                "    camera: []\n".
                "    microphone: ['self']\n".
                "    geolocation: ['*']\n".
                "    fullscreen: ['src']\n".
                "    payment: ['self', 'https://payments.example.com', 'https://*.example.org:8443', 'http://localhost:8000']\n".
                "    usb: default\n".
                "    midi: ~\n"
            );
        });

        $this->assertSame([], $deprecations);
        $this->assertIsArray($config);
        $this->assertIsArray($config['permissions_policy']);
        $this->assertIsArray($config['permissions_policy']['policies']);
        $this->assertSame(['self', 'https://payments.example.com', 'https://*.example.org:8443', 'http://localhost:8000'], $config['permissions_policy']['policies']['payment']);
    }

    public function testPermissionsPolicyWithNonStringValueInList(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Possible header values are *, self, src or a valid url starting with https://');

        $this->processYamlConfiguration(
            "permissions_policy:\n".
            "  enabled: true\n".
            "  policies:\n".
            "    camera: [123]\n"
        );
    }

    public function testPermissionsPolicyWithScalarValueIsRejectedWithoutWarning(): void
    {
        $warnings = [];
        // only warnings matter here: dependencies may trigger deprecations of their own
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$warnings, &$previousHandler): bool {
            if (\E_WARNING === $type) {
                $warnings[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $this->processYamlConfiguration(
                "permissions_policy:\n".
                "  enabled: true\n".
                "  policies:\n".
                "    camera: self\n"
            );
            $this->fail('An InvalidConfigurationException was expected.');
        } catch (InvalidConfigurationException $e) {
            $this->assertStringContainsString('Possible header values are *, self, src or a valid url starting with https://', $e->getMessage());
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $warnings);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNonStringClickjackingHeaders(): iterable
    {
        yield 'integer header' => ["clickjacking:\n  paths:\n    '^/': { header: 123 }\n"];
        yield 'integer shorthand' => ["clickjacking:\n  paths:\n    '^/': 123\n"];
        yield 'boolean header' => ["clickjacking:\n  paths:\n    '^/': { header: true }\n"];
    }

    /**
     * @dataProvider provideNonStringClickjackingHeaders
     */
    public function testClickjackingRejectsNonStringHeader(string $yaml): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Possible header values are DENY, SAMEORIGIN, ALLOW and ALLOW-FROM [url]');

        $this->processYamlConfiguration($yaml);
    }

    public function testClickjackingNormalizesHeaderCase(): void
    {
        $config = null;

        $this->assertSame([], $this->collectDeprecations(function () use (&$config): void {
            $config = $this->processYamlConfiguration(
                "clickjacking:\n".
                "  paths:\n".
                "    '^/a': sameorigin\n".
                "    '^/b': { header: 'allow' }\n".
                "    '^/c': ''\n".
                "    '^/d': deny\n"
            );
        }));

        $this->assertIsArray($config);
        $this->assertIsArray($config['clickjacking']);
        $this->assertSame([
            '^/a' => ['header' => 'SAMEORIGIN'],
            '^/b' => ['header' => 'ALLOW'],
            '^/c' => ['header' => 'DENY'],
            '^/d' => ['header' => 'DENY'],
        ], $config['clickjacking']['paths']);
    }

    /**
     * @group legacy
     *
     * @dataProvider provideAllowFromHeaders
     */
    public function testClickjackingAllowFromIsDeprecated(string $yamlHeader, string $header): void
    {
        $config = null;

        $deprecations = $this->collectDeprecations(function () use ($yamlHeader, &$config): void {
            $config = $this->processYamlConfiguration(
                "clickjacking:\n".
                "  paths:\n".
                "    '^/embed': $yamlHeader\n".
                "    '^/.*': DENY\n"
            );
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The value "%s" of a "nelmio_security.clickjacking.paths" option is deprecated and will not be accepted anymore in 4.0: browsers ignore "ALLOW-FROM", so any site can display these pages in a frame. Use "ALLOW" there, and list the sites allowed to frame them in the "frame-ancestors" directive of the Content Security Policy.', $header),
        ], $deprecations);

        // the header is still sent as configured until 4.0
        $this->assertIsArray($config);
        $this->assertIsArray($config['clickjacking']);
        $this->assertSame([
            '^/embed' => ['header' => $header],
            '^/.*' => ['header' => 'DENY'],
        ], $config['clickjacking']['paths']);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideAllowFromHeaders(): array
    {
        return [
            'shorthand' => ["'ALLOW-FROM https://partner.example.com'", 'ALLOW-FROM https://partner.example.com'],
            'header key' => ["{ header: 'ALLOW-FROM https://partner.example.com' }", 'ALLOW-FROM https://partner.example.com'],
        ];
    }

    public function testPermissionsPolicyWithAllValidValues(): void
    {
        $config = $this->processYamlConfiguration(
            "permissions_policy:\n".
            "  policies:\n".
            "    camera: ['*']\n".
            "    microphone: ['self']\n".
            "    geolocation: ['src']\n".
            "    fullscreen: ['https://example.com']\n".
            "    payment: ['https://secure-payment.com:8443']\n"
        );

        $this->assertIsArray($config['permissions_policy']);
        $this->assertArrayHasKey('policies', $config['permissions_policy']);
        $this->assertTrue($config['permissions_policy']['enabled']);
        $this->assertIsArray($config['permissions_policy']['policies']);

        /** @var array{camera: string[], microphone: string[], geolocation: string[], fullscreen: string[], payment: string[]} $policies */
        $policies = $config['permissions_policy']['policies'];
        $this->assertSame(['*'], $policies['camera']);
        $this->assertSame(['self'], $policies['microphone']);
        $this->assertSame(['src'], $policies['geolocation']);
        $this->assertSame(['https://example.com'], $policies['fullscreen']);
        $this->assertSame(['https://secure-payment.com:8443'], $policies['payment']);
    }

    public function testClickjackingDeniesEveryPathByDefault(): void
    {
        $config = $this->processYaml(['clickjacking' => []]);

        $this->assertIsArray($config['clickjacking']);
        $this->assertSame(['^/.*' => ['header' => 'DENY']], $config['clickjacking']['paths']);
    }

    public function testClickjackingPathsKeepTheirPatternAndGetANormalizedHeader(): void
    {
        $config = $this->processYaml(['clickjacking' => ['paths' => [
            '^/iframe-embed' => 'sameorigin',
            '^/no-header' => '',
            '^/no-options' => [],
        ]]]);

        $this->assertIsArray($config['clickjacking']);
        $this->assertSame([
            '^/iframe-embed' => ['header' => 'SAMEORIGIN'],
            '^/no-header' => ['header' => 'DENY'],
            '^/no-options' => ['header' => 'DENY'],
        ], $config['clickjacking']['paths']);
    }

    public function testCrossOriginIsolationPathsKeepTheirPattern(): void
    {
        $config = $this->processYaml(['cross_origin_isolation' => ['enabled' => true, 'paths' => [
            '^/embed-widget' => ['coep' => 'require-corp'],
        ]]]);

        $this->assertIsArray($config['cross_origin_isolation']);
        $this->assertIsArray($config['cross_origin_isolation']['paths']);
        $this->assertSame(['^/embed-widget'], array_keys($config['cross_origin_isolation']['paths']));
    }

    public function testTheReferrerPolicyHasDefaultPolicies(): void
    {
        $config = $this->processYaml(['referrer_policy' => ['enabled' => true]]);

        $this->assertIsArray($config['referrer_policy']);
        $this->assertSame(['no-referrer', 'no-referrer-when-downgrade'], $config['referrer_policy']['policies']);
    }

    public function testASingleReferrerPolicyCanBeGivenAsAString(): void
    {
        $config = $this->processYaml(['referrer_policy' => ['enabled' => true, 'policies' => 'strict-origin']]);

        $this->assertIsArray($config['referrer_policy']);
        $this->assertSame(['strict-origin'], $config['referrer_policy']['policies']);
    }

    public function testAnUnknownReferrerPolicyIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Unknown referrer policy "same-site".');

        $this->processYaml(['referrer_policy' => ['enabled' => true, 'policies' => ['same-site']]]);
    }

    /**
     * @dataProvider provideAllowedRedirectHosts
     *
     * @param list<array{host: string, subdomains: bool}> $expected
     */
    public function testEachAllowedRedirectHostSaysWhetherItsSubdomainsAreAllowed(string $allowList, array $expected): void
    {
        $config = $this->processYamlConfiguration("external_redirects:\n  allow_list:\n".$allowList);

        $this->assertIsArray($config['external_redirects']);
        $this->assertSame($expected, $config['external_redirects']['allow_list']);
    }

    public static function provideAllowedRedirectHosts(): iterable
    {
        yield 'a host name allows its subdomains' => [
            "    - symfony.com\n",
            [['host' => 'symfony.com', 'subdomains' => true]],
        ];
        yield 'subdomains turned off' => [
            "    - symfony.com: {subdomains: false}\n",
            [['host' => 'symfony.com', 'subdomains' => false]],
        ];
        yield 'subdomains turned on' => [
            "    - symfony.com: {subdomains: true}\n",
            [['host' => 'symfony.com', 'subdomains' => true]],
        ];
        yield 'a host name without options' => [
            "    - symfony.com: ~\n",
            [['host' => 'symfony.com', 'subdomains' => true]],
        ];
        yield 'the host name under the host key' => [
            "    - {host: symfony.com, subdomains: false}\n",
            [['host' => 'symfony.com', 'subdomains' => false]],
        ];
        yield 'a dash in the host name is kept' => [
            "    - my-site.example: {subdomains: false}\n",
            [['host' => 'my-site.example', 'subdomains' => false]],
        ];
        yield 'a number is read as a host name, as before' => [
            "    - 42\n",
            [['host' => '42', 'subdomains' => true]],
        ];
        yield 'both forms in one list' => [
            "    - twitter.com\n    - symfony.com: {subdomains: false}\n",
            [['host' => 'twitter.com', 'subdomains' => true], ['host' => 'symfony.com', 'subdomains' => false]],
        ];
    }

    /**
     * @dataProvider provideInvalidAllowedRedirectHosts
     */
    public function testAnInvalidAllowedRedirectHostIsRejected(string $allowList, string $expectedMessage): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Invalid configuration for path "nelmio_security.external_redirects.allow_list.0": '.$expectedMessage);

        $this->processYamlConfiguration("external_redirects:\n  allow_list:\n".$allowList);
    }

    public static function provideInvalidAllowedRedirectHosts(): iterable
    {
        yield 'a misspelt option' => [
            "    - symfony.com: {subdomain: false}\n",
            'Unrecognized option "subdomain" for an allowed host, write it "example.org" or "example.org: {subdomains: false}".',
        ];
        yield 'two host names in one entry' => [
            "    - {symfony.com: ~, twitter.com: ~}\n",
            'Unrecognized option "symfony.com", "twitter.com" for an allowed host, write it "example.org" or "example.org: {subdomains: false}".',
        ];
        yield 'options without a host name' => [
            "    - {subdomains: false}\n",
            'An allowed host needs a host name, write it "example.org" or "example.org: {subdomains: false}".',
        ];
        yield 'a host name that is not a string' => [
            "    - {host: [symfony.com], subdomains: false}\n",
            'An allowed host needs a host name, write it "example.org" or "example.org: {subdomains: false}".',
        ];
        yield 'subdomains that is not a boolean' => [
            "    - symfony.com: {subdomains: 'no'}\n",
            'The "subdomains" option of the allowed host "symfony.com" must be a boolean, got string.',
        ];
        yield 'no value' => [
            "    - ~\n",
            'An allowed host needs a host name, write it "example.org" or "example.org: {subdomains: false}".',
        ];
    }

    /**
     * @return mixed[]
     */
    private function processYamlConfiguration(string $config): array
    {
        $parsedYaml = (new Parser())->parse($config);
        $this->assertIsArray($parsedYaml);

        return $this->processYaml($parsedYaml);
    }

    /**
     * @param mixed[] $parsedYaml
     *
     * @return mixed[]
     */
    private function processYaml(array $parsedYaml): array
    {
        $processor = new Processor();
        $configDefinition = new Configuration();

        return $processor->processConfiguration($configDefinition, [$parsedYaml]);
    }

    /**
     * @param mixed[] $config
     *
     * @return mixed
     */
    private function getCspValue(array $config, string $kind, string $directive)
    {
        $csp = $config['csp'];
        self::assertIsArray($csp);
        $directives = $csp[$kind];
        self::assertIsArray($directives);

        return $directives[$directive] ?? null;
    }

    /**
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$deprecations, &$previousHandler): bool {
            if (\E_USER_DEPRECATED === $type) {
                $deprecations[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }
}
