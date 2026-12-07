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
            "    upgrade-insecure-requests: false\n".
            "    block-all-mixed-content: true\n"
        );

        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['report']);
        $this->assertIsArray($config['csp']['report']['script-src']);
        $this->assertSame(['self'], $config['csp']['report']['script-src']);
        $this->assertFalse($config['csp']['report']['upgrade-insecure-requests']);
        $this->assertTrue($config['csp']['report']['block-all-mixed-content']);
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
        $this->assertArrayHasKey('^/admin', $config['cross_origin_isolation']['paths']);
        $this->assertSame('credentialless', $config['cross_origin_isolation']['paths']['^/admin']['coep']);
        $this->assertFalse($config['cross_origin_isolation']['paths']['^/admin']['report_only']);
        $this->assertNull($config['cross_origin_isolation']['paths']['^/admin']['report_to']);
        $this->assertSame('same-origin-allow-popups', $config['cross_origin_isolation']['paths']['^/admin']['coop']);
        $this->assertSame('same-origin', $config['cross_origin_isolation']['paths']['^/admin']['corp']);
        $this->assertArrayHasKey('^/.*', $config['cross_origin_isolation']['paths']);
        $this->assertSame('unsafe-none', $config['cross_origin_isolation']['paths']['^/.*']['coep']);
        $this->assertSame('unsafe-none', $config['cross_origin_isolation']['paths']['^/.*']['coop']);
        $this->assertSame('same-site', $config['cross_origin_isolation']['paths']['^/.*']['corp']);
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
            "    interest_cohort: []\n"
        );

        $this->assertIsArray($config['permissions_policy']);
        $this->assertArrayHasKey('policies', $config['permissions_policy']);
        $this->assertTrue($config['permissions_policy']['enabled']);
        $this->assertIsArray($config['permissions_policy']['policies']);

        /** @var array{camera: string[], microphone: string[], geolocation: string[], encrypted_media: string[], interest_cohort: string[]} $policies */
        $policies = $config['permissions_policy']['policies'];
        $this->assertSame(['self'], $policies['camera']);
        $this->assertSame([], $policies['microphone']);
        $this->assertSame(['*'], $policies['geolocation']);
        $this->assertSame(['self', 'https://trusted-cdn.com'], $policies['encrypted_media']);
        $this->assertSame([], $policies['interest_cohort']);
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
        $config = $this->processYamlConfiguration(
            "clickjacking:\n".
            "  paths:\n".
            "    '^/a': sameorigin\n".
            "    '^/b': { header: 'ALLOW-FROM https://example.com' }\n".
            "    '^/c': ''\n"
        );

        $this->assertIsArray($config['clickjacking']);
        $this->assertSame([
            '^/a' => ['header' => 'SAMEORIGIN'],
            '^/b' => ['header' => 'ALLOW-FROM https://example.com'],
            '^/c' => ['header' => 'DENY'],
        ], $config['clickjacking']['paths']);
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

    /**
     * @return array<string, mixed>
     */
    private function processYamlConfiguration(string $config): array
    {
        $parser = new Parser();

        return $this->processYaml($parser->parse($config));
    }

    /**
     * @param mixed[] $parsedYaml
     *
     * @return array<string, mixed>
     */
    private function processYaml(array $parsedYaml): array
    {
        $processor = new Processor();
        $configDefinition = new Configuration();

        return $processor->processConfiguration($configDefinition, [$parsedYaml]);
    }
}
