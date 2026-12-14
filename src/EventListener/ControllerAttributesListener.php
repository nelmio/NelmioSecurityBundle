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

namespace Nelmio\SecurityBundle\EventListener;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\HeaderChange\AttributeChanges;
use Nelmio\SecurityBundle\SecurityHeaders;
use Symfony\Component\HttpKernel\Event\ControllerEvent;

/**
 * Applies the attributes of the bundle that the controller of a request carries.
 *
 * @internal
 */
final class ControllerAttributesListener
{
    private SecurityHeaders $securityHeaders;

    public function __construct(SecurityHeaders $securityHeaders)
    {
        $this->securityHeaders = $securityHeaders;
    }

    public function onKernelController(ControllerEvent $event): void
    {
        $controller = $event->getController();
        $attributes = $event->getAttributes();
        $controllerName = null;
        foreach (AttributeChanges::ATTRIBUTES as $class => $name) {
            foreach ($attributes[$class] ?? [] as $attribute) {
                $controllerName = $controllerName ?? self::describe($controller);

                foreach (AttributeChanges::read($attribute, \sprintf('#[%s] on %s', $name, $controllerName)) as $change) {
                    if ($change instanceof PolicyChange) {
                        $this->securityHeaders->addCspChange($change);
                    } else {
                        $this->securityHeaders->addHeaderChange($change);
                    }
                }
            }
        }
    }

    private static function describe(callable $controller): string
    {
        if ($controller instanceof \Closure) {
            return 'a closure';
        }

        if (\is_object($controller)) {
            $controller = [$controller, '__invoke'];
        }

        if (\is_array($controller)) {
            return \sprintf('%s::%s()', \is_object($controller[0]) ? $controller[0]::class : $controller[0], $controller[1]);
        }

        return \is_string($controller) ? $controller.'()' : 'the controller';
    }
}
