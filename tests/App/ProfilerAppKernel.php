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

namespace Nelmio\SecurityBundle\Tests\App;

use Symfony\Bundle\WebProfilerBundle\WebProfilerBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Bundle\Bundle;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * The test application, with the web profiler.
 */
final class ProfilerAppKernel extends AppKernel
{
    /**
     * @return list<Bundle>
     */
    public function registerBundles(): iterable
    {
        return [...parent::registerBundles(), new WebProfilerBundle()];
    }

    public function getCacheDir(): string
    {
        return \sprintf('%s/nelmio-security-bundle/var/profiler/cache', sys_get_temp_dir());
    }

    public function getLogDir(): string
    {
        return \sprintf('%s/nelmio-security-bundle/var/profiler/log', sys_get_temp_dir());
    }

    /**
     * Add RoutingConfigurator type declaration when dropping support for Symfony < 5.4.
     *
     * @param RoutingConfigurator $routes
     */
    protected function configureRoutes($routes): void
    {
        parent::configureRoutes($routes);

        // The routes of the web profiler are only written in XML before Symfony 7.3
        $format = is_file(\sprintf('%s/Resources/config/routing/wdt.php', \dirname((string) (new \ReflectionClass(WebProfilerBundle::class))->getFileName()))) ? 'php' : 'xml';
        $routes->import(\sprintf('@WebProfilerBundle/Resources/config/routing/wdt.%s', $format))->prefix('/_wdt');
        $routes->import(\sprintf('@WebProfilerBundle/Resources/config/routing/profiler.%s', $format))->prefix('/_profiler');
        $routes->import(\sprintf('%s/config/profiler_routes.yaml', $this->getProjectDir()));
    }

    protected function configureContainer(ContainerBuilder $containerBuilder, LoaderInterface $loader): void
    {
        parent::configureContainer($containerBuilder, $loader);

        $loader->load(\sprintf('%s/config/profiler.yaml', $this->getProjectDir()));
    }
}
