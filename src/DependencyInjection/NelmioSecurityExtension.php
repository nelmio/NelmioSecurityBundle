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

use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSetBuilderInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\ExternalRedirect\AllowedHosts;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;

/**
 * @phpstan-import-type NelmioSecurityConfig from Configuration
 */
final class NelmioSecurityExtension extends Extension
{
    public function load(array $configs, ContainerBuilder $container): void
    {
        $processor = new Processor();
        $configuration = new Configuration();
        /** @var NelmioSecurityConfig $config validated and normalized by the Configuration tree */
        $config = $processor->processConfiguration($configuration, $configs);
        $loader = new PhpFileLoader($container, new FileLocator(__DIR__.'/../Resources/config'));

        if (isset($config['signed_cookie']['names']) && [] !== $config['signed_cookie']['names']) {
            $loader->load('signed_cookie.php');
            $container->setParameter('nelmio_security.signed_cookie.names', $config['signed_cookie']['names']);
            $container->setParameter('nelmio_security.signer.secret', $config['signed_cookie']['secret']);
            $container->setParameter('nelmio_security.signer.hash_algo', $config['signed_cookie']['hash_algo']);
            $container->setParameter('nelmio_security.signer.legacy_hash_algo', $config['signed_cookie']['legacy_hash_algo']);
            $container->setParameter('nelmio_security.signer.separator', $config['signed_cookie']['separator']);
            $container->setParameter('nelmio_security.signer.accept_legacy_signatures', $config['signed_cookie']['accept_legacy_signatures']);
        }

        if (isset($config['clickjacking']) && [] !== $config['clickjacking']) {
            $loader->load('clickjacking.php');
            $container->setParameter('nelmio_security.clickjacking.paths', $config['clickjacking']['paths']);
            $container->setParameter('nelmio_security.clickjacking.hosts', $config['clickjacking']['hosts']);
            $container->setParameter('nelmio_security.clickjacking.content_types', $config['clickjacking']['content_types']);
        }

        if ($this->isConfigEnabled($container, $config['csp'])) {
            $loader->load('csp.php');

            $cspConfig = $config['csp'];

            $policyManager = $this->createBrowserAdaptivePolicyManager($container, $cspConfig);
            $enforceDefinition = $this->createDirectiveSetBuilder($cspConfig, 'enforce', $policyManager);
            $reportDefinition = $this->createDirectiveSetBuilder($cspConfig, 'report', $policyManager);

            $container->addDefinitions([
                'nelmio_security.directive_set_builder.report' => $reportDefinition,
                'nelmio_security.directive_set_builder.enforce' => $enforceDefinition,
            ]);

            $cspListenerDefinition = $container->getDefinition('nelmio_security.csp_listener');
            $cspListenerDefinition->setArguments([new Reference('nelmio_security.directive_set_builder.report'), new Reference('nelmio_security.directive_set_builder.enforce'), new Reference('nelmio_security.nonce_generator'), new Reference('nelmio_security.sha_computer'), (bool) $cspConfig['compat_headers'], $cspConfig['hosts'], $cspConfig['content_types'], null, new Reference('data_collector.dump', ContainerInterface::NULL_ON_INVALID_REFERENCE), $cspConfig['nonce']['request_headers']['script'], $cspConfig['nonce']['request_headers']['style'], $cspConfig['nonce']['shared']]);

            $container->setParameter('nelmio_security.csp.hash_algorithm', $cspConfig['hash']['algorithm']);

            if (isset($cspConfig['request_matcher'])) {
                $cspListenerDefinition->setArgument(7, new Reference($cspConfig['request_matcher']));
            }

            $cspViolationLogFilterDefinition = $container->getDefinition('nelmio_security.csp_report.filter');

            $container->setParameter('nelmio_security.csp.report_log_level', $cspConfig['report_endpoint']['log_level']);
            $container->getDefinition('nelmio_security.csp_reporter_controller')
                ->replaceArgument(3, $cspConfig['report_endpoint']['known_fields_only']);

            if (\count($cspConfig['report_endpoint']['dismiss']) > 0) {
                $container->getDefinition('nelmio_security.csp_report.filter.noise_detector_custom_rules')
                    ->replaceArgument(0, $cspConfig['report_endpoint']['dismiss']);
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_custom_rules')]);
            }

            if ($cspConfig['report_endpoint']['filters']['domains']) {
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_domains')]);
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_domains_regex')]);
            }

            if ($cspConfig['report_endpoint']['filters']['schemes']) {
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_schemes')]);
            }

            if ($cspConfig['report_endpoint']['filters']['injected_scripts']) {
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_injected_scripts')]);
            }

            if ($cspConfig['report_endpoint']['filters']['browser_bugs']) {
                $cspViolationLogFilterDefinition->addMethodCall('addNoiseDetector', [new Reference('nelmio_security.csp_report.filter.noise_detector_browser_bugs')]);
            }

            $loggerDefinition = $container->getDefinition('nelmio_security.csp_report.logger');
            $loggerDefinition->replaceArgument(0, new Reference($cspConfig['report_logger_service']));
            $loggerDefinition->replaceArgument(1, new Reference($cspConfig['report_endpoint']['log_formatter']));

            $logChannel = $cspConfig['report_endpoint']['log_channel'];
            if (null !== $logChannel && '' !== $logChannel) {
                $loggerDefinition->addTag('monolog.logger', ['channel' => $logChannel]);
            }
        }

        // @deprecated since NelmioSecurityBundle 3.4.0, to be removed in 4.0.
        if (isset($config['xss_protection']) && [] !== $config['xss_protection']) {
            $loader->load('xss_protection.php');

            $container->getDefinition('nelmio_security.xss_protection_listener')
                ->setArguments([$config['xss_protection']]);
        }

        if (isset($config['content_type']) && [] !== $config['content_type']) {
            $loader->load('content_type.php');
            $container->setParameter('nelmio_security.content_type.nosniff', $config['content_type']['nosniff']);
        }

        if (isset($config['external_redirects']) && [] !== $config['external_redirects']) {
            $loader->load('external_redirects.php');
            $container->setParameter('nelmio_security.external_redirects.override', $config['external_redirects']['override']);
            $container->setParameter('nelmio_security.external_redirects.forward_as', $config['external_redirects']['forward_as']);
            $container->setParameter('nelmio_security.external_redirects.abort', $config['external_redirects']['abort']);

            if ([] !== $config['external_redirects']['allow_list']) {
                $allowList = array_map(static function (array $allowed): array {
                    $host = parse_url($allowed['host'], \PHP_URL_HOST);

                    return ['host' => \is_string($host) ? $host : $allowed['host'], 'subdomains' => $allowed['subdomains']];
                }, $config['external_redirects']['allow_list']);
                $container->setParameter('nelmio_security.external_redirects.allow_list', AllowedHosts::toPattern($allowList));
            }
            if (!$config['external_redirects']['log']) {
                $def = $container->getDefinition('nelmio_security.external_redirect_listener');
                $def->replaceArgument(4, null);
            }
        }

        if ($this->isConfigEnabled($container, $config['flexible_ssl'])) {
            $loader->load('flexible_ssl.php');

            $container->setParameter('nelmio_security.flexible_ssl.cookie_name', $config['flexible_ssl']['cookie_name']);
            $container->setParameter('nelmio_security.flexible_ssl.unsecured_logout', $config['flexible_ssl']['unsecured_logout']);
        }

        if ($this->isConfigEnabled($container, $config['forced_ssl'])) {
            $loader->load('forced_ssl.php');
            if ($config['forced_ssl']['hsts_max_age'] > 0) {
                $def = $container->getDefinition('nelmio_security.forced_ssl_listener');
                $def->addTag('kernel.event_listener', ['event' => 'kernel.response', 'method' => 'onKernelResponse']);
            }
            $container->setParameter('nelmio_security.forced_ssl.hsts_max_age', $config['forced_ssl']['hsts_max_age']);
            $container->setParameter('nelmio_security.forced_ssl.hsts_subdomains', $config['forced_ssl']['hsts_subdomains']);
            $container->setParameter('nelmio_security.forced_ssl.hsts_preload', $config['forced_ssl']['hsts_preload']);
            $container->setParameter('nelmio_security.forced_ssl.allow_list', $config['forced_ssl']['allow_list']);
            $container->setParameter('nelmio_security.forced_ssl.hosts', $config['forced_ssl']['hosts']);
            $container->setParameter('nelmio_security.forced_ssl.redirect_status_code', $config['forced_ssl']['redirect_status_code']);
        }

        if ($this->isConfigEnabled($container, $config['referrer_policy'])) {
            $loader->load('referrer_policy.php');
            $container->setParameter('nelmio_security.referrer_policy.policies', $config['referrer_policy']['policies']);
        }

        if ($this->isConfigEnabled($container, $config['permissions_policy'])) {
            $loader->load('permissions_policy.php');
            $container->setParameter('nelmio_security.permissions_policy.policies', $config['permissions_policy']['policies'] ?? []);
        }

        if ($this->isConfigEnabled($container, $config['cross_origin_isolation'])) {
            $loader->load('cross_origin_isolation.php');
            $container->getDefinition('nelmio_security.cross_origin_isolation_listener')
                ->replaceArgument(0, $config['cross_origin_isolation']['paths']);
        }

        if ([] !== $config['reporting_endpoints']) {
            $loader->load('reporting_endpoints.php');
            $container->getDefinition('nelmio_security.reporting_endpoints_listener')
                ->replaceArgument(0, $config['reporting_endpoints']);
        }

        $loader->load('security_headers.php');

        $loader->load('data_collector.php');
        $container->getDefinition('nelmio_security.data_collector')
            ->replaceArgument(0, $container->getParameterBag()->escapeValue($this->getProfilerSettings($container, $config)));

        // The secret is not needed, and would otherwise be dumped with the services reviewing the configuration
        unset($config['signed_cookie']['secret']);
        $reviewedConfig = $container->getParameterBag()->escapeValue($config);

        $container->getDefinition('nelmio_security.data_collector')
            ->replaceArgument(1, $reviewedConfig);

        if (class_exists(Command::class)) {
            $loader->load('security_check.php');

            $container->getDefinition('nelmio_security.security_check_command')
                ->replaceArgument(0, $reviewedConfig);
        }
    }

    /**
     * What the web profiler needs to know of the configuration: which option
     * turns on each header, and what restricts the Content Security Policy.
     *
     * @phpstan-param NelmioSecurityConfig $config
     *
     * @return array{
     *     features: array<string, bool>,
     *     csp: array{hosts: list<string>, content_types: list<string>, request_matcher: string|null},
     *     signed_cookies: list<string>,
     * }
     */
    private function getProfilerSettings(ContainerBuilder $container, array $config): array
    {
        $cspEnabled = $this->isConfigEnabled($container, $config['csp']);

        return [
            'features' => [
                'csp' => $cspEnabled,
                'forced_ssl.hsts_max_age' => $this->isConfigEnabled($container, $config['forced_ssl']) && $config['forced_ssl']['hsts_max_age'] > 0,
                'clickjacking' => isset($config['clickjacking']) && [] !== $config['clickjacking'],
                'content_type.nosniff' => isset($config['content_type']) && $config['content_type']['nosniff'],
                'referrer_policy' => $this->isConfigEnabled($container, $config['referrer_policy']),
                'permissions_policy' => $this->isConfigEnabled($container, $config['permissions_policy']),
                'cross_origin_isolation' => $this->isConfigEnabled($container, $config['cross_origin_isolation']),
                'reporting_endpoints' => [] !== $config['reporting_endpoints'],
                'xss_protection' => isset($config['xss_protection']) && [] !== $config['xss_protection'],
                'signed_cookie' => isset($config['signed_cookie']['names']) && [] !== $config['signed_cookie']['names'],
            ],
            'csp' => [
                'hosts' => $cspEnabled ? $config['csp']['hosts'] : [],
                'content_types' => $cspEnabled ? $config['csp']['content_types'] : [],
                'request_matcher' => $cspEnabled ? $config['csp']['request_matcher'] : null,
            ],
            'signed_cookies' => $config['signed_cookie']['names'] ?? [],
        ];
    }

    /**
     * Up to 3.10, the deprecated browser_adaptive option of either policy gives one policy manager, with a
     * user agent parser, to both of them.
     *
     * @phpstan-param array{
     *  enforce?: array{
     *      browser_adaptive: array{
     *          enabled: bool,
     *          parser: string
     *      }
     *  },
     *  report?: array{
     *      browser_adaptive: array{
     *          enabled: bool,
     *          parser: string
     *      }
     *  }
     * } $config
     */
    private function createBrowserAdaptivePolicyManager(ContainerBuilder $container, array $config): ?Definition
    {
        $policyManager = null;

        foreach (['enforce', 'report'] as $type) {
            if (!isset($config[$type]) || !$config[$type]['browser_adaptive']['enabled']) {
                continue;
            }

            $container->setParameter('nelmio_browser_adaptive_parser', $config[$type]['browser_adaptive']['parser']);

            $uaParser = $container->getDefinition('nelmio_security.ua_parser');
            $uaParser->setArguments([new Reference('nelmio_security.ua_parser.ua_php')]);

            $policyManager ??= new Definition(PolicyManager::class, [new Reference('nelmio_security.ua_parser')]);
        }

        return $policyManager;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @phpstan-param 'enforce'|'report' $type
     */
    private function createDirectiveSetBuilder(array $config, string $type, ?Definition $policyManager): Definition
    {
        $builderDefinition = new Definition(DirectiveSetBuilderInterface::class);

        if (null === $policyManager) {
            $builderDefinition->setFactory([ConfigurationDirectiveSetBuilder::class, 'create']);
            $builderDefinition->setArguments([$config, $type]);
        } else {
            $builderDefinition->setFactory([ConfigurationDirectiveSetBuilder::class, 'createWithPolicyManager']);
            $builderDefinition->setArguments([$policyManager, $config, $type]);
        }

        return $builderDefinition;
    }
}
