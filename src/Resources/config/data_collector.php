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

use Nelmio\SecurityBundle\DataCollector\NelmioSecurityDataCollector;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ReferenceConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\abstract_arg;

return static function (ContainerConfigurator $containerConfigurator): void {
    $containerConfigurator->services()
        // Removed with the other unused services when the profiler is disabled
        ->set('nelmio_security.data_collector', NelmioSecurityDataCollector::class)
            ->args([
                abstract_arg('what the configuration turns on'),
                abstract_arg('the configuration of the bundle'),
                (new ReferenceConfigurator('parameter_bag'))->nullOnInvalid(),
                (new ReferenceConfigurator('nelmio_security.csp_report.filter'))->nullOnInvalid(),
                (new ReferenceConfigurator('request_stack'))->nullOnInvalid(),
                (new ReferenceConfigurator('data_collector.dump'))->nullOnInvalid(),
            ])
            ->tag('data_collector', [
                'id' => NelmioSecurityDataCollector::NAME,
                'template' => '@NelmioSecurity/Collector/nelmio_security.html.twig',
            ]);
};
