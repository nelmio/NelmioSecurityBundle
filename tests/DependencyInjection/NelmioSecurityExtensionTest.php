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

use Nelmio\SecurityBundle\Command\SecurityCheckCommand;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGenerator;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGeneratorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputer;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputerInterface;
use Nelmio\SecurityBundle\DataCollector\NelmioSecurityDataCollector;
use Nelmio\SecurityBundle\DependencyInjection\NelmioSecurityExtension;
use Nelmio\SecurityBundle\EventListener\ClickjackingListener;
use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
use Nelmio\SecurityBundle\EventListener\CrossOriginPolicyListener;
use Nelmio\SecurityBundle\EventListener\ExternalRedirectListener;
use Nelmio\SecurityBundle\EventListener\FlexibleSslListener;
use Nelmio\SecurityBundle\EventListener\ForcedSslListener;
use Nelmio\SecurityBundle\EventListener\PermissionsPolicyListener;
use Nelmio\SecurityBundle\EventListener\ReportingEndpointsListener;
use Nelmio\SecurityBundle\EventListener\SignedCookieListener;
use Nelmio\SecurityBundle\ExternalRedirect\AllowListBasedTargetValidator;
use Nelmio\SecurityBundle\SecurityHeaders;
use Nelmio\SecurityBundle\Signer;
use Nelmio\SecurityBundle\Twig\SecurityHeadersExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;

final class NelmioSecurityExtensionTest extends TestCase
{
    private NelmioSecurityExtension $extension;

    protected function setUp(): void
    {
        $this->extension = new NelmioSecurityExtension();
    }

    public function testLoadSignedCookie(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'signed_cookie' => [
                    'names' => ['name1', 'name2'],
                    'secret' => 's3cr3t',
                    'hash_algo' => 'hash',
                    'legacy_hash_algo' => 'legacy_hash',
                    'separator' => 'value_separator',
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.signed_cookie.names', ['name1', 'name2']);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.secret', 's3cr3t');
        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.hash_algo', 'hash');
        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.legacy_hash_algo', 'legacy_hash');
        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.separator', 'value_separator');
        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.accept_legacy_signatures', false);

        $this->assertServiceIdClass($container, 'nelmio_security.signed_cookie_listener', SignedCookieListener::class);
        $this->assertServiceIdClass($container, 'nelmio_security.signer', Signer::class);
    }

    public function testLoadSignedCookieAcceptingLegacySignatures(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'signed_cookie' => [
                    'hash_algo' => 'sha256',
                    'accept_legacy_signatures' => true,
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.accept_legacy_signatures', true);
        $this->assertSame('%nelmio_security.signer.accept_legacy_signatures%', $container->getDefinition('nelmio_security.signer')->getArgument(4));
    }

    public function testSignedCookieHashAlgorithmDefaultsToSha256(): void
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
            $container = new ContainerBuilder();
            $this->extension->load([
                [
                    'signed_cookie' => [],
                ],
            ], $container);
        } finally {
            restore_error_handler();
        }

        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.hash_algo', 'sha256');
        $this->assertSame([], $deprecations);
    }

    /**
     * `hash_algo: ~` is how a configuration spells "use the default": it gave sha256 up to 3.9.0.
     */
    public function testSignedCookieHashAlgorithmSetToNullFallsBackToSha256(): void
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
            $container = new ContainerBuilder();
            $this->extension->load([
                [
                    'signed_cookie' => [
                        'hash_algo' => null,
                    ],
                ],
            ], $container);
        } finally {
            restore_error_handler();
        }

        $this->assertContainerWithParameterValue($container, 'nelmio_security.signer.hash_algo', 'sha256');
        $this->assertSame([], $deprecations);
    }

    /**
     * `~` is how a configuration spells "use the default", as the documentation of log_formatter does.
     *
     * @dataProvider provideCspReportLoggerServices
     *
     * @param array<string, mixed> $cspConfig
     */
    public function testCspReportLoggerServices(array $cspConfig, int $argument, string $expectedServiceId): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => $cspConfig,
            ],
        ], $container);

        $service = $container->getDefinition('nelmio_security.csp_report.logger')->getArgument($argument);
        $this->assertInstanceOf(Reference::class, $service);
        $this->assertSame($expectedServiceId, (string) $service);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, int, string}>
     */
    public static function provideCspReportLoggerServices(): iterable
    {
        yield 'log formatter set to null' => [['report_endpoint' => ['log_formatter' => null]], 1, 'nelmio_security.csp_report.log_formatter'];
        yield 'logger set to null' => [['report_logger_service' => null], 0, 'logger'];
        yield 'log formatter left out' => [[], 1, 'nelmio_security.csp_report.log_formatter'];
        yield 'logger left out' => [[], 0, 'logger'];
        yield 'own log formatter' => [['report_endpoint' => ['log_formatter' => 'app.csp_log_formatter']], 1, 'app.csp_log_formatter'];
        yield 'own logger' => [['report_logger_service' => 'monolog.logger.security'], 0, 'monolog.logger.security'];
    }

    public function testTheCspListenerIsResetBetweenRequests(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                ],
            ],
        ], $container);

        $this->assertSame(
            [['method' => 'reset']],
            $container->getDefinition('nelmio_security.csp_listener')->getTag('kernel.reset')
        );
    }

    public function testTheCspListenerGetsTheNonceRequestHeaders(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'nonce' => ['shared' => false, 'request_headers' => ['script' => 'X-CSP-Script-Nonce', 'style' => 'X-CSP-Style-Nonce']],
                ],
            ],
        ], $container);

        $definition = $container->getDefinition('nelmio_security.csp_listener');
        $this->assertSame('X-CSP-Script-Nonce', $definition->getArgument(9));
        $this->assertSame('X-CSP-Style-Nonce', $definition->getArgument(10));
        $this->assertFalse($definition->getArgument(11));
    }

    public function testTheCspListenerSharesTheNonceByDefault(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                ],
            ],
        ], $container);

        $this->assertTrue($container->getDefinition('nelmio_security.csp_listener')->getArgument(11));
    }

    public function testTheCspListenerReadsNoNonceFromTheRequestByDefault(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                ],
            ],
        ], $container);

        $definition = $container->getDefinition('nelmio_security.csp_listener');
        $this->assertNull($definition->getArgument(9));
        $this->assertNull($definition->getArgument(10));
    }

    public function testTheUserAgentParserServicesAreDeprecated(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                ],
            ],
        ], $container);

        foreach (['nelmio_security.ua_parser', 'nelmio_security.ua_parser.ua_php'] as $id) {
            $definition = $container->getDefinition($id);
            $this->assertTrue($definition->isDeprecated(), $id);
            $this->assertSame([
                'package' => 'nelmio/security-bundle',
                'version' => '3.10.0',
                'message' => \sprintf('The "%s" service is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.', $id),
            ], $definition->getDeprecation($id));
        }

        $provider = $container->getDefinition('nelmio_security.ua_parser.ua_php.provider');
        $this->assertTrue($provider->isDeprecated());
        $this->assertSame([
            'package' => 'nelmio/security-bundle',
            'version' => '3.10.0',
            'message' => 'The "nelmio_security.ua_parser.ua_php.provider" service is deprecated and will be removed in 4.0, which no longer requires "ua-parser/uap-php".',
        ], $provider->getDeprecation('nelmio_security.ua_parser.ua_php.provider'));

        // the browser bugs noise detector no longer needs a user agent parser
        $this->assertSame([], $container->getDefinition('nelmio_security.csp_report.filter.noise_detector_browser_bugs')->getArguments());
    }

    public function testThePolicyManagerServiceIsDeprecated(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                ],
            ],
        ], $container);

        $definition = $container->getDefinition('nelmio_security.policy_manager');
        $this->assertTrue($definition->isDeprecated());
        $this->assertSame([
            'package' => 'nelmio/security-bundle',
            'version' => '3.10.0',
            'message' => 'The "nelmio_security.policy_manager" service is deprecated and will be removed in 4.0: every browser gets the whole policy.',
        ], $definition->getDeprecation('nelmio_security.policy_manager'));
    }

    public function testTheDirectiveSetBuildersNeedNoPolicyManager(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'report' => ['script-src' => ['self']],
                ],
            ],
        ], $container);

        foreach (['enforce', 'report'] as $kind) {
            $definition = $container->getDefinition('nelmio_security.directive_set_builder.'.$kind);
            $this->assertSame([ConfigurationDirectiveSetBuilder::class, 'create'], $definition->getFactory(), $kind);
            $this->assertCount(2, $definition->getArguments(), $kind);
            $this->assertIsArray($definition->getArgument(0), $kind);
            $this->assertSame($kind, $definition->getArgument(1), $kind);
        }
    }

    /**
     * Up to 3.10, one policy manager serves both policies as soon as one of them enables browser_adaptive.
     *
     * @group legacy
     */
    public function testBrowserAdaptiveStillGivesAPolicyManagerToTheDirectiveSetBuilders(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self'], 'browser_adaptive' => true],
                    'report' => ['script-src' => ['self']],
                ],
            ],
        ], $container);

        $policyManagers = [];
        foreach (['enforce', 'report'] as $kind) {
            $definition = $container->getDefinition('nelmio_security.directive_set_builder.'.$kind);
            $this->assertSame([ConfigurationDirectiveSetBuilder::class, 'createWithPolicyManager'], $definition->getFactory(), $kind);
            $this->assertCount(3, $definition->getArguments(), $kind);
            $policyManager = $definition->getArgument(0);
            $this->assertInstanceOf(Definition::class, $policyManager, $kind);
            $this->assertSame(PolicyManager::class, $policyManager->getClass(), $kind);
            $arguments = $policyManager->getArguments();
            $this->assertCount(1, $arguments, $kind);
            $this->assertInstanceOf(Reference::class, $arguments[0], $kind);
            $this->assertSame('nelmio_security.ua_parser', (string) $arguments[0], $kind);
            $this->assertIsArray($definition->getArgument(1), $kind);
            $this->assertSame($kind, $definition->getArgument(2), $kind);
            $policyManagers[] = $policyManager;
        }

        $this->assertSame($policyManagers[0], $policyManagers[1]);
    }

    public function testLoadClickJacking(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'clickjacking' => [
                    'paths' => ['^/frames/' => ['header' => 'ALLOW']],
                    'content_types' => ['text/html'],
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.clickjacking.paths', ['^/frames/' => ['header' => 'ALLOW']]);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.clickjacking.content_types', ['text/html']);

        $this->assertServiceIdClass($container, 'nelmio_security.clickjacking_listener', ClickjackingListener::class);
    }

    public function testFlexibleSsl(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'flexible_ssl' => [
                    'cookie_name' => 'auth',
                    'unsecured_logout' => false,
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.flexible_ssl.cookie_name', 'auth');
        $this->assertContainerWithParameterValue($container, 'nelmio_security.flexible_ssl.unsecured_logout', false);

        $this->assertServiceIdClass($container, 'nelmio_security.flexible_ssl_listener', FlexibleSslListener::class);
    }

    public function testLoadExternalRedirect(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'external_redirects' => [
                    'abort' => true,
                    'allow_list' => ['twitter.com', 'https://www.facebook.com'],
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.external_redirects.override', null);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.external_redirects.abort', true);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.external_redirects.forward_as', null);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.external_redirects.allow_list', '(?:.*\.twitter\.com|.*\.www\.facebook\.com|twitter\.com|www\.facebook\.com)');

        $this->assertServiceIdClass($container, 'nelmio_security.external_redirect_listener', ExternalRedirectListener::class);
        $this->assertServiceIdClass($container, 'nelmio_security.external_redirect.target_validator.allow_list', AllowListBasedTargetValidator::class);

        $this->assertTrue($container->hasAlias('nelmio_security.external_redirect.target_validator'));
        $this->assertSame('nelmio_security.external_redirect.target_validator.allow_list', (string) $container->getAlias('nelmio_security.external_redirect.target_validator'));
    }

    /**
     * @dataProvider provideReportFilters
     *
     * @param array<string, bool> $filters
     * @param list<string>        $noiseDetectors
     */
    public function testEachReportFilterAddsItsNoiseDetectors(array $filters, array $noiseDetectors): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'report_endpoint' => ['filters' => $filters],
                ],
            ],
        ], $container);

        $this->assertSame($noiseDetectors, $this->getNoiseDetectors($container));
    }

    public static function provideReportFilters(): iterable
    {
        $none = ['domains' => false, 'schemes' => false, 'browser_bugs' => false, 'injected_scripts' => false];

        yield 'every filter by default' => [[], [
            'nelmio_security.csp_report.filter.noise_detector_domains',
            'nelmio_security.csp_report.filter.noise_detector_domains_regex',
            'nelmio_security.csp_report.filter.noise_detector_schemes',
            'nelmio_security.csp_report.filter.noise_detector_injected_scripts',
            'nelmio_security.csp_report.filter.noise_detector_browser_bugs',
        ]];
        yield 'no filter' => [$none, []];
        yield 'domains' => [['domains' => true] + $none, [
            'nelmio_security.csp_report.filter.noise_detector_domains',
            'nelmio_security.csp_report.filter.noise_detector_domains_regex',
        ]];
        yield 'schemes' => [['schemes' => true] + $none, ['nelmio_security.csp_report.filter.noise_detector_schemes']];
        yield 'injected scripts' => [['injected_scripts' => true] + $none, ['nelmio_security.csp_report.filter.noise_detector_injected_scripts']];
        yield 'browser bugs' => [['browser_bugs' => true] + $none, ['nelmio_security.csp_report.filter.noise_detector_browser_bugs']];
    }

    public function testDismissedReportsAddTheCustomRulesNoiseDetector(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'report_endpoint' => [
                        'filters' => ['domains' => false, 'schemes' => false, 'browser_bugs' => false, 'injected_scripts' => false],
                        'dismiss' => ['cdn-assets.example.org' => ['script-src']],
                    ],
                ],
            ],
        ], $container);

        $this->assertSame(['nelmio_security.csp_report.filter.noise_detector_custom_rules'], $this->getNoiseDetectors($container));
        $this->assertSame(
            ['cdn-assets.example.org' => ['script-src']],
            $container->getDefinition('nelmio_security.csp_report.filter.noise_detector_custom_rules')->getArgument(0)
        );
    }

    /**
     * @dataProvider provideReportLogChannels
     *
     * @param list<array<string, string>> $tags
     */
    public function testTheReportLoggerUsesTheConfiguredServicesAndChannel(?string $logChannel, array $tags): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'report_logger_service' => 'app.csp_logger',
                    'report_endpoint' => [
                        'log_formatter' => 'app.csp_log_formatter',
                        'log_channel' => $logChannel,
                    ],
                ],
            ],
        ], $container);

        $logger = $container->getDefinition('nelmio_security.csp_report.logger');
        $this->assertReferenceTo('app.csp_logger', $logger->getArgument(0));
        $this->assertReferenceTo('app.csp_log_formatter', $logger->getArgument(1));
        $this->assertSame($tags, $logger->getTag('monolog.logger'));
    }

    public static function provideReportLogChannels(): iterable
    {
        yield 'no channel' => [null, []];
        yield 'empty channel' => ['', []];
        yield 'a channel' => ['csp', [['channel' => 'csp']]];
    }

    public function testTheCspListenerUsesTheConfiguredRequestMatcher(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'csp' => [
                    'enforce' => ['default-src' => ['self']],
                    'request_matcher' => 'app.csp_request_matcher',
                ],
            ],
        ], $container);

        $this->assertReferenceTo('app.csp_request_matcher', $container->getDefinition('nelmio_security.csp_listener')->getArgument(7));
    }

    /**
     * @dataProvider provideExternalRedirectsLog
     */
    public function testExternalRedirectsAreOnlyLoggedWhenAsked(?bool $log, bool $logged): void
    {
        $config = ['abort' => true];
        if (null !== $log) {
            $config['log'] = $log;
        }

        $container = new ContainerBuilder();
        $this->extension->load([['external_redirects' => $config]], $container);

        $arguments = $container->getDefinition('nelmio_security.external_redirect_listener')->getArguments();
        $this->assertSame($logged, null !== $arguments[4]);
        $this->assertNotNull($arguments[3], 'The target validator is still passed.');
        $this->assertNotNull($arguments[5], 'The router is still passed.');
    }

    public static function provideExternalRedirectsLog(): iterable
    {
        yield 'not logged by default' => [null, false];
        yield 'not logged' => [false, false];
        yield 'logged' => [true, true];
    }

    public function testTheLeadingDotsOfTheAllowedHostsAreIgnored(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'external_redirects' => [
                    'abort' => true,
                    'allow_list' => ['.example.org', 'https://.example.net/path'],
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue(
            $container,
            'nelmio_security.external_redirects.allow_list',
            '(?:.*\.example\.org|.*\.example\.net|example\.org|example\.net)'
        );
    }

    /**
     * @dataProvider provideRedirectTargets
     */
    public function testAnAllowedHostCanLeaveOutItsSubdomains(string $target, bool $allowed): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'external_redirects' => [
                    'abort' => true,
                    'allow_list' => [
                        'twitter.com',
                        ['symfony.com' => ['subdomains' => false]],
                        ['https://.example.org/path' => ['subdomains' => false]],
                        ['host' => 'example.net', 'subdomains' => true],
                    ],
                ],
            ],
        ], $container);

        $allowList = $container->getParameter('nelmio_security.external_redirects.allow_list');
        $this->assertIsString($allowList);

        $this->assertSame($allowed, (new AllowListBasedTargetValidator($allowList))->isTargetAllowed($target));
    }

    public static function provideRedirectTargets(): iterable
    {
        yield 'a host allowed with its subdomains' => ['https://twitter.com/', true];
        yield 'a subdomain of a host allowed with its subdomains' => ['https://api.twitter.com/', true];
        yield 'a host allowed without its subdomains' => ['https://symfony.com/', true];
        yield 'a subdomain of a host allowed without its subdomains' => ['https://www.symfony.com/', false];
        yield 'a deeper subdomain of a host allowed without its subdomains' => ['https://a.b.symfony.com/', false];
        yield 'the host of a URL allowed without its subdomains' => ['https://example.org/', true];
        yield 'a subdomain of the host of a URL allowed without its subdomains' => ['https://www.example.org/', false];
        yield 'the host key allowing the subdomains' => ['https://www.example.net/', true];
        yield 'a host not listed' => ['https://example.com/', false];
    }

    public function testTheAllowedHostsKeepTheirPatternWhenAllAllowTheirSubdomains(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'external_redirects' => [
                    'abort' => true,
                    'allow_list' => ['twitter.com', ['symfony.com' => ['subdomains' => true]], ['host' => 'example.org']],
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue(
            $container,
            'nelmio_security.external_redirects.allow_list',
            '(?:.*\.twitter\.com|.*\.symfony\.com|.*\.example\.org|twitter\.com|symfony\.com|example\.org)'
        );
    }

    /**
     * @dataProvider provideHstsMaxAges
     */
    public function testTheForcedSslListenerOnlySendsHstsWithAMaxAge(?int $maxAge, bool $hsts): void
    {
        $config = ['enabled' => true];
        if (null !== $maxAge) {
            $config['hsts_max_age'] = $maxAge;
        }

        $container = new ContainerBuilder();
        $this->extension->load([['forced_ssl' => $config]], $container);

        $responseTags = array_values(array_filter(
            $container->getDefinition('nelmio_security.forced_ssl_listener')->getTag('kernel.event_listener'),
            static function ($tag): bool {
                return \is_array($tag) && 'kernel.response' === ($tag['event'] ?? null);
            }
        ));
        $this->assertSame($hsts ? [['event' => 'kernel.response', 'method' => 'onKernelResponse']] : [], $responseTags);
    }

    public static function provideHstsMaxAges(): iterable
    {
        yield 'no max-age' => [null, false];
        yield 'a max-age of 0' => [0, false];
        yield 'a max-age' => [31536000, true];
    }

    public function testForcedSslRedirectsWithA302ByDefault(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([['forced_ssl' => ['enabled' => true]]], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.redirect_status_code', 302);
    }

    public function testLoadForcedSsl(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'forced_ssl' => [
                    'enabled' => true,
                    'allow_list' => ['^/unsecure/'],
                    'hosts' => ['^\.example\.org$'],
                    'redirect_status_code' => 301,
                    'hsts_max_age' => 2592000,
                    'hsts_subdomains' => true,
                ],
            ],
        ], $container);

        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.hsts_max_age', 2592000);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.hsts_subdomains', true);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.hsts_preload', false);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.allow_list', ['^/unsecure/']);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.hosts', ['^\.example\.org$']);
        $this->assertContainerWithParameterValue($container, 'nelmio_security.forced_ssl.redirect_status_code', 301);

        $this->assertServiceIdClass($container, 'nelmio_security.forced_ssl_listener', ForcedSslListener::class);

        $listener = $container->findDefinition('nelmio_security.forced_ssl_listener');
        $this->assertCount(2, $listener->getTag('kernel.event_listener'));
    }

    public function testLoadCrossOriginIsolation(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'cross_origin_isolation' => [
                    'enabled' => true,
                    'paths' => [
                        '^/admin' => [
                            'coep' => 'require-corp',
                            'coop' => 'same-origin',
                            'corp' => 'same-origin',
                        ],
                        '^/.*' => [
                            'coep' => 'unsafe-none',
                            'coop' => 'unsafe-none',
                            'corp' => 'same-site',
                        ],
                    ],
                ],
            ],
        ], $container);

        $this->assertServiceIdClass($container, 'nelmio_security.cross_origin_isolation_listener', CrossOriginPolicyListener::class);

        $definition = $container->getDefinition('nelmio_security.cross_origin_isolation_listener');
        $this->assertSame([
            '^/admin' => [
                'coep' => 'require-corp',
                'coop' => 'same-origin',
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
        ], $definition->getArgument(0));
    }

    public function testCrossOriginIsolationDisabled(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'cross_origin_isolation' => [
                    'enabled' => false,
                ],
            ],
        ], $container);

        $this->assertFalse($container->hasDefinition('nelmio_security.cross_origin_isolation_listener'));
    }

    public function testReportControllerKeepsTheReportsAsSentByDefault(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([['csp' => ['enforce' => ['default-src' => ['self']]]]], $container);

        $this->assertFalse($container->getDefinition('nelmio_security.csp_reporter_controller')->getArgument(3));
    }

    public function testReportControllerOnlyKeepsTheKnownFieldsWhenConfigured(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([['csp' => ['report_endpoint' => ['known_fields_only' => true]]]], $container);

        $this->assertTrue($container->getDefinition('nelmio_security.csp_reporter_controller')->getArgument(3));
    }

    public function testLoadReportingEndpoints(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([
            [
                'reporting_endpoints' => [
                    'csp-endpoint' => '/csp/report',
                ],
            ],
        ], $container);

        $this->assertServiceIdClass($container, 'nelmio_security.reporting_endpoints_listener', ReportingEndpointsListener::class);
        $this->assertSame(['csp-endpoint' => '/csp/report'], $container->getDefinition('nelmio_security.reporting_endpoints_listener')->getArgument(0));
    }

    public function testNoReportingEndpointsListenerWithoutEndpoint(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([[]], $container);

        $this->assertFalse($container->hasDefinition('nelmio_security.reporting_endpoints_listener'));
    }

    public function testCspServicesAreAutowirable(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([['csp' => []]], $container);

        $this->assertAliasOf($container, ContentSecurityPolicyListener::class, 'nelmio_security.csp_listener', ContentSecurityPolicyListener::class);
        $this->assertAliasOf($container, NonceGeneratorInterface::class, 'nelmio_security.nonce_generator', NonceGenerator::class);
        $this->assertAliasOf($container, ShaComputerInterface::class, 'nelmio_security.sha_computer', ShaComputer::class);
    }

    /**
     * @dataProvider provideCspConfigurations
     *
     * @param array<string, mixed> $config
     */
    public function testTheSecurityHeadersServiceIsAlwaysRegistered(array $config): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([$config], $container);

        $this->assertAliasOf($container, SecurityHeaders::class, 'nelmio_security.security_headers', SecurityHeaders::class);
        $definition = $container->getDefinition('nelmio_security.security_headers');
        $listener = $definition->getArgument(1);
        $this->assertInstanceOf(Reference::class, $listener);
        $this->assertSame('nelmio_security.csp_listener', (string) $listener);
        // Without a policy, the service still takes the changes, which the profiler shows as not applied
        $this->assertSame(ContainerInterface::NULL_ON_INVALID_REFERENCE, $listener->getInvalidBehavior());

        $this->assertSame([['event' => 'kernel.controller', 'method' => 'onKernelController']], $container->getDefinition('nelmio_security.controller_attributes_listener')->getTag('kernel.event_listener'));
        $this->assertSame(SecurityHeadersExtension::class, $container->getDefinition('nelmio_security.security_headers.twig_extension')->getClass());
        $this->assertTrue($container->getDefinition('nelmio_security.security_headers.twig_runtime')->hasTag('twig.runtime'));
    }

    public static function provideCspConfigurations(): iterable
    {
        yield 'with a policy' => [['csp' => []]];
        yield 'without policy' => [[]];
    }

    public function testPermissionsPolicyEnabledWithoutPolicies(): void
    {
        $container = new ContainerBuilder();

        // only warnings matter here: dependencies may trigger deprecations of their own
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$previousHandler): bool {
            if (\E_WARNING === $type) {
                throw new \ErrorException($message, 0, $type, $file, $line);
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $this->extension->load([
                [
                    'permissions_policy' => [
                        'enabled' => true,
                    ],
                ],
            ], $container);
        } finally {
            restore_error_handler();
        }

        $this->assertContainerWithParameterValue($container, 'nelmio_security.permissions_policy.policies', []);
        $this->assertServiceIdClass($container, 'nelmio_security.permissions_policy_listener', PermissionsPolicyListener::class);
    }

    public function testTheSecurityCheckCommandReceivesTheConfiguration(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([[
            'signed_cookie' => ['names' => ['remember_me'], 'secret' => 's3cr3t', 'hash_algo' => 'sha256'],
            'csp' => ['enforce' => ['img-src' => ['https://example.com/a%20b']]],
        ]], $container);

        $this->assertServiceIdClass($container, 'nelmio_security.security_check_command', SecurityCheckCommand::class);
        $definition = $container->getDefinition('nelmio_security.security_check_command');
        $this->assertSame([['command' => 'nelmio:security:check', 'description' => SecurityCheckCommand::DESCRIPTION]], $definition->getTag('console.command'));

        $config = $definition->getArgument(0);
        $this->assertIsArray($config);
        $this->assertSame(['names' => ['remember_me'], 'hash_algo' => 'sha256', 'legacy_hash_algo' => null, 'separator' => '.', 'accept_legacy_signatures' => false], $config['signed_cookie']);
        // Escaped, so that the container does not read it as a parameter
        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertSame(['https://example.com/a%%20b'], $config['csp']['enforce']['img-src']);

        // The routes are reviewed where the application has a router
        $router = $definition->getArgument(2);
        $this->assertInstanceOf(Reference::class, $router);
        $this->assertSame('router', (string) $router);
        $this->assertSame(ContainerInterface::NULL_ON_INVALID_REFERENCE, $router->getInvalidBehavior());
    }

    public function testTheDataCollectorReceivesTheConfiguration(): void
    {
        $container = new ContainerBuilder();
        $this->extension->load([[
            'signed_cookie' => ['names' => ['remember_me'], 'secret' => 's3cr3t', 'hash_algo' => 'sha256'],
            'csp' => [
                'hosts' => ['example.com'],
                'content_types' => ['text/html'],
                'enforce' => ['img-src' => ['https://example.com/a%20b']],
            ],
            'forced_ssl' => ['enabled' => true],
            'referrer_policy' => ['enabled' => true],
        ]], $container);

        $this->assertServiceIdClass($container, 'nelmio_security.data_collector', NelmioSecurityDataCollector::class);
        $definition = $container->getDefinition('nelmio_security.data_collector');
        $this->assertSame([['id' => 'nelmio_security', 'template' => '@NelmioSecurity/Collector/nelmio_security.html.twig']], $definition->getTag('data_collector'));

        $this->assertSame([
            'features' => [
                'csp' => true,
                // forced_ssl without hsts_max_age sends no Strict-Transport-Security header
                'forced_ssl.hsts_max_age' => false,
                'clickjacking' => false,
                'content_type.nosniff' => false,
                'referrer_policy' => true,
                'permissions_policy' => false,
                'cross_origin_isolation' => false,
                'reporting_endpoints' => false,
                'xss_protection' => false,
                'signed_cookie' => true,
            ],
            'csp' => ['hosts' => ['example.com'], 'content_types' => ['text/html'], 'request_matcher' => null],
            'signed_cookies' => ['remember_me'],
        ], $definition->getArgument(0));

        $config = $definition->getArgument(1);
        $this->assertIsArray($config);
        $this->assertSame(['names' => ['remember_me'], 'hash_algo' => 'sha256', 'legacy_hash_algo' => null, 'separator' => '.', 'accept_legacy_signatures' => false], $config['signed_cookie']);
        $this->assertIsArray($config['csp']);
        $this->assertIsArray($config['csp']['enforce']);
        $this->assertSame(['https://example.com/a%%20b'], $config['csp']['enforce']['img-src']);
    }

    /**
     * @return list<string>
     */
    private function getNoiseDetectors(ContainerBuilder $container): array
    {
        $noiseDetectors = [];
        foreach ($container->getDefinition('nelmio_security.csp_report.filter')->getMethodCalls() as $call) {
            $this->assertIsArray($call);
            $this->assertSame('addNoiseDetector', $call[0]);
            $this->assertIsArray($call[1]);
            $this->assertInstanceOf(Reference::class, $call[1][0]);
            $noiseDetectors[] = (string) $call[1][0];
        }

        return $noiseDetectors;
    }

    /**
     * @param mixed $argument
     */
    private function assertReferenceTo(string $serviceId, $argument): void
    {
        $this->assertInstanceOf(Reference::class, $argument);
        $this->assertSame($serviceId, (string) $argument);
    }

    private function assertAliasOf(ContainerBuilder $container, string $alias, string $serviceId, string $className): void
    {
        $this->assertTrue($container->hasAlias($alias), \sprintf('Alias "%s" is not registered.', $alias));
        $this->assertSame($serviceId, (string) $container->getAlias($alias));
        $this->assertServiceIdClass($container, $serviceId, $className);
    }

    private function assertServiceIdClass(ContainerBuilder $container, string $serviceId, string $className): void
    {
        $this->assertSame($className, $container->findDefinition($serviceId)->getClass());
    }

    /** @param mixed $value */
    private function assertContainerWithParameterValue(ContainerBuilder $container, string $parameterName, $value): void
    {
        $this->assertSame($value, $container->getParameter($parameterName));
    }
}
