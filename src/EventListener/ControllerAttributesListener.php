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

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\SecurityHeaders;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Kernel;

/**
 * Applies the attributes of the bundle that the controller of a request carries.
 *
 * Symfony reads the attributes of controllers from 6.2 on. With an older version, a controller
 * carrying one of these attributes stops with an exception: an attribute ignored without a word
 * would leave the page with another policy than its code says.
 *
 * @internal
 */
final class ControllerAttributesListener
{
    private const ATTRIBUTE_NAMESPACE = 'Nelmio\\SecurityBundle\\Attribute\\';

    private SecurityHeaders $securityHeaders;
    private bool $attributesSupported;

    /**
     * @param bool|null $attributesSupported whether Symfony reads the attributes of controllers, detected when null
     */
    public function __construct(SecurityHeaders $securityHeaders, ?bool $attributesSupported = null)
    {
        $this->securityHeaders = $securityHeaders;
        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        $this->attributesSupported = $attributesSupported ?? method_exists(ControllerEvent::class, 'getAttributes');
    }

    public function onKernelController(ControllerEvent $event): void
    {
        $controller = $event->getController();

        if (!$this->attributesSupported) {
            self::refuseAttributes($controller);

            return;
        }

        $attributes = $event->getAttributes()[ContentSecurityPolicy::class] ?? [];
        if ([] === $attributes) {
            return;
        }

        $origin = \sprintf('#[ContentSecurityPolicy] on %s', self::describe($controller));
        foreach ($attributes as $attribute) {
            if (!$attribute instanceof ContentSecurityPolicy) {
                continue;
            }

            try {
                $changes = self::readChanges($attribute, $origin);
            } catch (\InvalidArgumentException $e) {
                throw new \InvalidArgumentException(\sprintf('%s: %s', $origin, $e->getMessage()), 0, $e);
            }

            foreach ($changes as $change) {
                $this->securityHeaders->addCspChange($change);
            }
        }
    }

    /**
     * @return list<PolicyChange>
     */
    private static function readChanges(ContentSecurityPolicy $attribute, string $origin): array
    {
        if ([] === $attribute->add && [] === $attribute->set) {
            throw new \InvalidArgumentException('the attribute changes nothing: give the sources to add, or the values to set, by directive.');
        }

        $changes = [];
        foreach ($attribute->add as $directive => $sources) {
            $changes[] = PolicyChange::add(self::readDirective($directive), $sources, $attribute->policy, $origin);
        }
        foreach ($attribute->set as $directive => $value) {
            $changes[] = PolicyChange::set(self::readDirective($directive), $value, $attribute->policy, $origin);
        }

        return $changes;
    }

    /**
     * @param int|string $directive
     */
    private static function readDirective($directive): string
    {
        if (!\is_string($directive)) {
            throw new \InvalidArgumentException('the changes are given by directive, as "directive" => value.');
        }

        return $directive;
    }

    /**
     * Before Symfony 6.2, which reads the attributes of controllers.
     */
    private static function refuseAttributes(callable $controller): void
    {
        // Before PHP 8, an attribute is a comment
        if (\PHP_VERSION_ID < 80000) {
            return;
        }

        foreach (self::readAttributeNames($controller) as $name) {
            if (0 === strpos($name, self::ATTRIBUTE_NAMESPACE)) {
                throw new \LogicException(\sprintf('The #[%s] attribute on %s needs Symfony 6.2 or later, which reads the attributes of controllers: this application runs Symfony %s. Call the %s service from the controller instead.', substr($name, \strlen(self::ATTRIBUTE_NAMESPACE)), self::describe($controller), Kernel::VERSION, SecurityHeaders::class));
            }
        }
    }

    /**
     * The names of the attributes of the controller and of its class.
     *
     * @return list<string>
     */
    private static function readAttributeNames(callable $controller): array
    {
        if (\is_array($controller)) {
            /** @var class-string|object $target */
            $target = $controller[0];
            $class = new \ReflectionClass($target);
            $reflectors = [$class, $class->getMethod($controller[1])];
        } elseif (\is_string($controller) && false !== strpos($controller, '::')) {
            /** @var class-string $className */
            [$className, $method] = explode('::', $controller, 2);
            $class = new \ReflectionClass($className);
            $reflectors = [$class, $class->getMethod($method)];
        } elseif (\is_object($controller) && !$controller instanceof \Closure) {
            $class = new \ReflectionClass($controller);
            $reflectors = [$class, $class->getMethod('__invoke')];
        } else {
            $reflectors = [new \ReflectionFunction(\Closure::fromCallable($controller))];
        }

        $names = [];
        foreach ($reflectors as $reflector) {
            foreach ($reflector->getAttributes() as $attribute) {
                $names[] = $attribute->getName();
            }
        }

        return $names;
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
            return \sprintf('%s::%s()', \is_object($controller[0]) ? \get_class($controller[0]) : $controller[0], $controller[1]);
        }

        return \is_string($controller) ? $controller.'()' : 'the controller';
    }
}
