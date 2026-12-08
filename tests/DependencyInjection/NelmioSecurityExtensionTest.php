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

use Nelmio\SecurityBundle\DependencyInjection\NelmioSecurityExtension;
use Nelmio\SecurityBundle\EventListener\ClickjackingListener;
use Nelmio\SecurityBundle\EventListener\CrossOriginPolicyListener;
use Nelmio\SecurityBundle\EventListener\ExternalRedirectListener;
use Nelmio\SecurityBundle\EventListener\FlexibleSslListener;
use Nelmio\SecurityBundle\EventListener\ForcedSslListener;
use Nelmio\SecurityBundle\EventListener\PermissionsPolicyListener;
use Nelmio\SecurityBundle\EventListener\SignedCookieListener;
use Nelmio\SecurityBundle\ExternalRedirect\AllowListBasedTargetValidator;
use Nelmio\SecurityBundle\Signer;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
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
