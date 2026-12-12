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

use Nelmio\SecurityBundle\EventListener\ControllerAttributesListener;
use Nelmio\SecurityBundle\SecurityHeaders;
use Nelmio\SecurityBundle\Twig\SecurityHeadersExtension;
use Nelmio\SecurityBundle\Twig\SecurityHeadersRuntime;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ReferenceConfigurator;

// Registered whether the headers they change are configured or not: a change to a header the
// bundle does not send is ignored, and the profiler says so
return static function (ContainerConfigurator $containerConfigurator): void {
    $containerConfigurator->services()

        ->set('nelmio_security.security_headers', SecurityHeaders::class)
            ->args([
                new ReferenceConfigurator('request_stack'),
                (new ReferenceConfigurator('nelmio_security.csp_listener'))->nullOnInvalid(),
            ])

        ->alias(SecurityHeaders::class, 'nelmio_security.security_headers')

        ->set('nelmio_security.controller_attributes_listener', ControllerAttributesListener::class)
            ->args([
                new ReferenceConfigurator('nelmio_security.security_headers'),
            ])
            ->tag('kernel.event_listener', [
                'event' => 'kernel.controller',
                'method' => 'onKernelController',
            ])

        ->set('nelmio_security.security_headers.twig_extension', SecurityHeadersExtension::class)
            ->tag('twig.extension')

        ->set('nelmio_security.security_headers.twig_runtime', SecurityHeadersRuntime::class)
            ->args([
                new ReferenceConfigurator('nelmio_security.security_headers'),
            ])
            ->tag('twig.runtime');
};
