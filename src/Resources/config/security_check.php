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

use Nelmio\SecurityBundle\Command\SecurityCheckCommand;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ReferenceConfigurator;

return static function (ContainerConfigurator $containerConfigurator): void {
    $containerConfigurator->services()
        ->set('nelmio_security.security_check_command', SecurityCheckCommand::class)
            ->args([
                [], // the configuration of the bundle, set by the extension
                (new ReferenceConfigurator('parameter_bag'))->nullOnInvalid(),
                (new ReferenceConfigurator('router'))->nullOnInvalid(),
            ])
            ->tag('console.command', [
                'command' => SecurityCheckCommand::NAME,
                'description' => SecurityCheckCommand::DESCRIPTION,
            ]);
};
