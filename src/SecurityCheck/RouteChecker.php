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

namespace Nelmio\SecurityBundle\SecurityCheck;

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;
use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\HeaderChange\AttributeChanges;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\PermissionsPolicy\Mapping;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\RouteCollection;

/**
 * Lists the routes whose controller relaxes a policy with the attributes of the bundle.
 *
 * The attributes are read by reflection, without running a request: a controller given by a
 * service id, rather than by its class, is not read.
 *
 * @internal
 */
final class RouteChecker
{
    /**
     * Every check, by identifier.
     */
    public const CHECKS = [
        'csp.routes',
        'framing.routes',
        'referrer_policy.routes',
        'permissions_policy.routes',
    ];

    /**
     * The check that reviews the changes made by each attribute.
     */
    private const CHECK_BY_ATTRIBUTE = [
        ContentSecurityPolicy::class => 'csp.routes',
        PermissionsPolicy::class => 'permissions_policy.routes',
        FrameOptions::class => 'framing.routes',
        ReferrerPolicy::class => 'referrer_policy.routes',
    ];

    /**
     * Directives a script runs under.
     */
    private const SCRIPT_DIRECTIVES = ['default-src', 'script-src', 'script-src-elem', 'script-src-attr'];

    /**
     * Sources any attacker can serve a script from.
     */
    private const WILDCARD_SCRIPT_SOURCES = ['*', 'http:', 'https:', 'data:'];

    /**
     * Sources of frame-ancestors that let any site frame the page.
     */
    private const ANY_SITE_ANCESTORS = ['*', 'http:', 'https:'];

    /**
     * Sources that allow nothing more.
     */
    private const NEUTRAL_SOURCES = ["'none'", "'report-sample'"];

    /**
     * What each referrer policy sends to other origins: 0 nothing, 1 the origin, 2 the full URL.
     */
    private const REFERRER_LEAKS = [
        'no-referrer' => 0,
        'same-origin' => 0,
        'origin' => 1,
        'strict-origin' => 1,
        'origin-when-cross-origin' => 1,
        'strict-origin-when-cross-origin' => 1,
        'no-referrer-when-downgrade' => 2,
        'unsafe-url' => 2,
    ];

    private const REFERRER_LEAK_NAMES = ['nothing', 'only the origin', 'the full URL'];

    /**
     * The policy browsers apply when the header gives none.
     */
    private const DEFAULT_REFERRER_POLICY = 'strict-origin-when-cross-origin';

    private bool $attributesSupported;

    /**
     * @param bool|null $attributesSupported whether the attributes of controllers apply, detected when null
     */
    public function __construct(?bool $attributesSupported = null)
    {
        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        $this->attributesSupported = $attributesSupported ?? (\PHP_VERSION_ID >= 80000 && method_exists(ControllerEvent::class, 'getAttributes'));
    }

    /**
     * Why the routes are not reviewed, null when they are.
     */
    public function getUnsupportedReason(): ?string
    {
        if ($this->attributesSupported) {
            return null;
        }

        return \sprintf('The routes are not reviewed: the attributes of controllers apply from PHP 8.0 and Symfony 6.2 on, and this application runs PHP %s and Symfony %s.', \PHP_VERSION, Kernel::VERSION);
    }

    /**
     * @param array<mixed> $config the processed configuration of the bundle
     *
     * @return list<Finding> the findings, the most severe first
     */
    public function check(array $config, RouteCollection $routes): array
    {
        $findings = [];
        foreach ($routes->all() as $name => $route) {
            foreach ($this->checkRoute($config, $name, $route->getDefault('_controller')) as $finding) {
                $findings[] = $finding;
            }
        }

        return Finding::sortBySeverity($findings);
    }

    /**
     * @param array<mixed> $config     the processed configuration of the bundle
     * @param mixed        $controller the controller of the route, as the router gives it
     *
     * @return list<Finding> the findings, the most severe first; none when the controller is not read
     */
    public function checkRoute(array $config, string $routeName, $controller): array
    {
        $reflected = $this->attributesSupported ? self::reflectController($controller) : null;
        if (null === $reflected) {
            return [];
        }

        return Finding::sortBySeverity(iterator_to_array(self::reviewRoute($config, $routeName, ...$reflected), false));
    }

    /**
     * The routes whose controller is not read, with their controller.
     *
     * @return array<string, string>
     */
    public function findUnreadRoutes(RouteCollection $routes): array
    {
        $unread = [];
        if ($this->attributesSupported) {
            foreach ($routes->all() as $name => $route) {
                $controller = $route->getDefault('_controller');
                if (null !== $controller && null === self::reflectController($controller)) {
                    $unread[$name] = self::formatController($controller);
                }
            }
        }

        return $unread;
    }

    /**
     * @param array<mixed>                                         $config
     * @param \ReflectionClass<object>|\ReflectionFunctionAbstract ...$reflectors the class of the controller, then its method or function
     *
     * @return \Generator<Finding>
     */
    private static function reviewRoute(array $config, string $routeName, string $controllerName, \Reflector ...$reflectors): \Generator
    {
        $route = \sprintf('The route "%s" (%s)', $routeName, $controllerName);

        $cspChanges = new PolicyChanges();
        $headerChanges = [];
        foreach (AttributeChanges::ATTRIBUTES as $class => $attributeName) {
            $origin = \sprintf('#[%s] on %s', $attributeName, $controllerName);

            try {
                foreach ($reflectors as $reflector) {
                    foreach ($reflector->getAttributes($class) as $attribute) {
                        foreach (AttributeChanges::read($attribute->newInstance(), $origin) as $change) {
                            if ($change instanceof PolicyChange) {
                                $cspChanges->add($change);
                            } else {
                                $headerChanges[$change->getHeader()][] = $change;
                            }
                        }
                    }
                }
            } catch (\InvalidArgumentException|\Error $e) {
                yield new Finding(
                    Finding::ERROR,
                    self::CHECK_BY_ATTRIBUTE[$class],
                    \sprintf('%s stops with an exception: %s', $route, $e->getMessage()),
                    \sprintf('Fix the #[%s] attribute: the page is not served as it is.', $attributeName)
                );

                return;
            }
        }

        /** @var array{enabled?: bool, enforce?: array<string, mixed>, report?: array<string, mixed>} $csp the processed configuration */
        $csp = self::getArray($config, 'csp') ?? [];
        $cspEnabled = self::isTrue($csp, 'enabled');
        $enforced = null;
        if ($cspEnabled && [] !== $cspChanges->all()) {
            $enforced = yield from self::checkContentSecurityPolicy($csp, $route, $cspChanges);
        }

        if (isset($config['clickjacking']) && [] !== $config['clickjacking'] && isset($headerChanges[HeaderChange::FRAME_OPTIONS])) {
            $enforced = $enforced ?? ($cspEnabled ? DirectiveSet::fromConfig($csp, PolicyChange::ENFORCE) : null);
            yield from self::checkFrameOptions($route, $headerChanges[HeaderChange::FRAME_OPTIONS], $enforced);
        }

        $referrerPolicy = self::getArray($config, 'referrer_policy') ?? [];
        if (self::isTrue($referrerPolicy, 'enabled') && isset($headerChanges[HeaderChange::REFERRER_POLICY])) {
            yield from self::checkReferrerPolicy($referrerPolicy, $route, $headerChanges[HeaderChange::REFERRER_POLICY]);
        }

        $permissionsPolicy = self::getArray($config, 'permissions_policy') ?? [];
        if (self::isTrue($permissionsPolicy, 'enabled') && isset($headerChanges[HeaderChange::PERMISSIONS_POLICY])) {
            yield from self::checkPermissionsPolicy($permissionsPolicy, $route, $headerChanges[HeaderChange::PERMISSIONS_POLICY]);
        }
    }

    /**
     * Applies the changes to the policies as configured, as the listener does, and lists the
     * sources each changed directive allows that it did not.
     *
     * @param array{enabled?: bool, enforce?: array<string, mixed>, report?: array<string, mixed>} $csp
     *
     * @return \Generator<int, Finding, mixed, DirectiveSet> the enforced policy, once changed
     */
    private static function checkContentSecurityPolicy(array $csp, string $route, PolicyChanges $changes): \Generator
    {
        $directives = [];
        foreach ($changes->all() as $change) {
            $directives[$change->getDirective()] = true;
        }

        $changed = [];
        $relaxed = [];
        foreach ([PolicyChange::ENFORCE, PolicyChange::REPORT] as $policy) {
            $before = DirectiveSet::fromConfig($csp, $policy);
            $after = clone $before;
            $changes->applyTo($after, $policy);
            $changed[$policy] = $after;

            foreach (array_keys($directives) as $directive) {
                $allowed = self::findAllowedSources($before, $after, $directive);
                if ([] !== $allowed) {
                    $relaxed[$directive][$policy] = $allowed;
                }
            }
        }

        if ([] === $relaxed) {
            return $changed[PolicyChange::ENFORCE];
        }

        // the policy is named when both are sent, or when only the report-only one is
        $labels = [
            PolicyChange::ENFORCE => $changed[PolicyChange::REPORT]->isEmpty() ? '' : ' of the enforced policy',
            PolicyChange::REPORT => ' of the report-only policy',
        ];

        $relaxations = [];
        foreach ($relaxed as $directive => $policies) {
            $enforce = $policies[PolicyChange::ENFORCE] ?? null;
            $report = $policies[PolicyChange::REPORT] ?? null;
            $entries = null !== $enforce && $enforce === $report
                ? ['' => $enforce]
                : array_filter([$labels[PolicyChange::ENFORCE] => $enforce, $labels[PolicyChange::REPORT] => $report]);

            foreach ($entries as $label => $sources) {
                $relaxations[] = \sprintf('%s%s now allows %s%s', $directive, $label, implode(' ', $sources), self::describeRisk($directive, $sources));
            }
        }

        yield new Finding(
            Finding::INFO,
            'csp.routes',
            \sprintf('%s relaxes the Content Security Policy: %s.', $route, implode('; ', $relaxations)),
            'Make sure the page needs these sources, and allow them as precisely as it can.'
        );

        return $changed[PolicyChange::ENFORCE];
    }

    /**
     * The sources a directive allows once changed that it did not allow before.
     *
     * @return list<string>
     */
    private static function findAllowedSources(DirectiveSet $before, DirectiveSet $after, string $directive): array
    {
        // these directives restrict nothing, or only tell where to send the reports
        if (\in_array(DirectiveSet::getNames()[$directive], [DirectiveSet::TYPE_NO_VALUE, DirectiveSet::TYPE_URI_REFERENCE, DirectiveSet::TYPE_REPORTING_GROUP], true)) {
            return [];
        }

        $previous = self::findEffectiveSources($before, $directive);
        $current = self::findEffectiveSources($after, $directive);

        // a directive that was not set allowed anything: a value restricts it
        if (null === $previous || null === $current) {
            return [];
        }

        return array_values(array_diff($current, $previous, self::NEUTRAL_SOURCES));
    }

    /**
     * The sources a directive allows, following its fallbacks; null when nothing restricts it.
     *
     * @return list<string>|null
     */
    private static function findEffectiveSources(DirectiveSet $directiveSet, string $directive): ?array
    {
        // adding no source gives the directive the value the browser applies, without 'none'
        $probe = clone $directiveSet;
        if (!$probe->addSources($directive, [])) {
            return null;
        }

        $value = $probe->getDirective($directive);
        $sources = true === $value ? [] : preg_split('/\s+/', $value, -1, \PREG_SPLIT_NO_EMPTY);

        return false === $sources ? [] : $sources;
    }

    /**
     * @param list<string> $sources
     */
    private static function describeRisk(string $directive, array $sources): string
    {
        $risks = [];
        if (\in_array($directive, self::SCRIPT_DIRECTIVES, true)) {
            $lowerSources = array_map('strtolower', $sources);
            if (\in_array("'unsafe-eval'", $lowerSources, true)) {
                $risks[] = 'with \'unsafe-eval\', injected code can run strings as scripts';
            }
            if (\in_array("'unsafe-inline'", $lowerSources, true)) {
                $risks[] = 'with \'unsafe-inline\', any injected inline script runs unless the response carries a nonce or a hash';
            }
            if (\in_array("'unsafe-hashes'", $lowerSources, true)) {
                $risks[] = 'with \'unsafe-hashes\', the event handlers whose hash is listed run';
            }
            $wildcards = array_values(array_intersect($lowerSources, self::WILDCARD_SCRIPT_SOURCES));
            if ([] !== $wildcards) {
                $risks[] = \sprintf('any attacker can serve a script from %s', implode(', ', $wildcards));
            }
        } elseif ('frame-ancestors' === $directive && [] !== array_intersect(array_map('strtolower', $sources), self::ANY_SITE_ANCESTORS)) {
            $risks[] = 'any site can frame the page';
        }

        return [] === $risks ? '' : \sprintf(' (%s)', implode('; ', $risks));
    }

    /**
     * @param non-empty-list<HeaderChange> $changes
     *
     * @return \Generator<Finding>
     */
    private static function checkFrameOptions(string $route, array $changes, ?DirectiveSet $enforced): \Generator
    {
        // the last change wins
        $value = $changes[\count($changes) - 1]->getValue()[0];

        if ('SAMEORIGIN' === $value) {
            yield new Finding(
                Finding::INFO,
                'framing.routes',
                \sprintf('%s sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.', $route),
                'Make sure the page is meant to be framed.'
            );

            return;
        }

        if ('ALLOW' !== $value) {
            return;
        }

        $ancestors = null === $enforced ? null : self::findEffectiveSources($enforced, 'frame-ancestors');
        if (null === $ancestors) {
            $framing = 'any site can frame it, as no enforced Content Security Policy sets frame-ancestors';
        } elseif ([] !== array_intersect(array_map('strtolower', $ancestors), self::ANY_SITE_ANCESTORS)) {
            $framing = \sprintf('any site can frame it, as frame-ancestors of the enforced policy allows %s', implode(' ', $ancestors));
        } else {
            $framing = \sprintf('frame-ancestors of the enforced policy decides which sites can frame it: %s', [] === $ancestors ? 'none' : implode(' ', $ancestors));
        }

        yield new Finding(
            Finding::INFO,
            'framing.routes',
            \sprintf('%s sends no X-Frame-Options header: %s.', $route, $framing),
            'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.'
        );
    }

    /**
     * @param array<mixed>                 $referrerPolicy
     * @param non-empty-list<HeaderChange> $changes
     *
     * @return \Generator<Finding>
     */
    private static function checkReferrerPolicy(array $referrerPolicy, string $route, array $changes): \Generator
    {
        // the last change wins
        $policy = self::findEffectiveReferrerPolicy($changes[\count($changes) - 1]->getValue());
        $configured = self::findEffectiveReferrerPolicy(self::getArray($referrerPolicy, 'policies') ?? []);

        if (self::REFERRER_LEAKS[$policy] <= self::REFERRER_LEAKS[$configured]) {
            return;
        }

        yield new Finding(
            Finding::INFO,
            'referrer_policy.routes',
            \sprintf('%s applies the referrer policy "%s", which sends %s of the page to other origins, where the configuration sends %s.', $route, $policy, self::REFERRER_LEAK_NAMES[self::REFERRER_LEAKS[$policy]], self::REFERRER_LEAK_NAMES[self::REFERRER_LEAKS[$configured]]),
            'Make sure the URL of the page holds nothing private, such as a token or an identifier, before sending it to other sites.'
        );
    }

    /**
     * Browsers apply the last policy of the list they know.
     *
     * @param array<mixed> $policies
     */
    private static function findEffectiveReferrerPolicy(array $policies): string
    {
        $effective = self::DEFAULT_REFERRER_POLICY;
        foreach ($policies as $policy) {
            if (\is_string($policy) && isset(self::REFERRER_LEAKS[$policy])) {
                $effective = $policy;
            }
        }

        return $effective;
    }

    /**
     * @param array<mixed>                 $permissionsPolicy
     * @param non-empty-list<HeaderChange> $changes
     *
     * @return \Generator<Finding>
     */
    private static function checkPermissionsPolicy(array $permissionsPolicy, string $route, array $changes): \Generator
    {
        $configured = [];
        foreach (self::getArray($permissionsPolicy, 'policies') ?? [] as $feature => $allowlist) {
            if (\is_array($allowlist)) {
                $configured[str_replace('_', '-', (string) $feature)] = array_values(array_filter($allowlist, 'is_string'));
            }
        }

        // the last change of each feature wins
        $allowlists = [];
        foreach ($changes as $change) {
            $allowlists[(string) $change->getFeature()] = $change->getValue();
        }

        $relaxations = [];
        foreach ($allowlists as $feature => $allowlist) {
            // a feature left out, or set to "default", gets the allowlist browsers give it
            $previous = $configured[$feature] ?? array_values(Mapping::get($feature));
            if (\in_array(Mapping::VALUE_ALL, $previous, true) || [] === array_diff($allowlist, $previous)) {
                continue;
            }

            $relaxations[] = \sprintf(
                '%s=(%s) instead of %s=(%s)%s',
                $feature,
                implode(' ', HeaderChange::formatAllowlist($allowlist)),
                $feature,
                implode(' ', HeaderChange::formatAllowlist($previous)),
                isset($configured[$feature]) ? '' : ', the allowlist browsers give it'
            );
        }

        if ([] === $relaxations) {
            return;
        }

        yield new Finding(
            Finding::INFO,
            'permissions_policy.routes',
            \sprintf('%s relaxes the Permissions-Policy: %s.', $route, implode('; ', $relaxations)),
            'Make sure the page uses these features, and allow them only to the origins that need them.'
        );
    }

    /**
     * The name of a controller, and the reflectors of its class and of its method or function, as
     * Symfony reads the attributes of controllers; null when the controller cannot be read without
     * the container.
     *
     * @param mixed $controller
     *
     * @return array{0: string, 1: \ReflectionClass<object>|\ReflectionFunctionAbstract, 2?: \ReflectionFunctionAbstract}|null
     */
    private static function reflectController($controller): ?array
    {
        if ($controller instanceof \Closure) {
            $function = new \ReflectionFunction($controller);
            $class = false !== strpos($function->getName(), '{closure') ? null : $function->getClosureScopeClass();

            return null === $class ? ['a closure', $function] : [\sprintf('%s::%s()', $class->getName(), $function->getName()), $class, $function];
        }

        if (\is_object($controller)) {
            $controller = [$controller, '__invoke'];
        }

        if (\is_array($controller) && isset($controller[0], $controller[1]) && \is_string($controller[1])) {
            $class = $controller[0];
            $method = $controller[1];
        } elseif (\is_string($controller) && false !== strpos($controller, '::')) {
            [$class, $method] = explode('::', $controller, 2);
        } elseif (\is_string($controller) && class_exists($controller)) {
            $class = $controller;
            $method = '__invoke';
        } elseif (\is_string($controller) && \function_exists($controller)) {
            return [$controller.'()', new \ReflectionFunction($controller)];
        } else {
            return null;
        }

        if (\is_string($class) ? !class_exists($class) : !\is_object($class)) {
            return null;
        }

        $reflectionClass = new \ReflectionClass($class);
        if (!$reflectionClass->hasMethod($method)) {
            return null;
        }

        return [\sprintf('%s::%s()', $reflectionClass->getName(), $method), $reflectionClass, $reflectionClass->getMethod($method)];
    }

    /**
     * @param mixed $controller
     */
    private static function formatController($controller): string
    {
        if (\is_array($controller) && [0, 1] === array_keys($controller) && \is_string($controller[0]) && \is_string($controller[1])) {
            return \sprintf('%s::%s', $controller[0], $controller[1]);
        }

        return \is_string($controller) ? $controller : \gettype($controller);
    }

    /**
     * @param array<mixed> $config
     *
     * @return array<mixed>|null
     */
    private static function getArray(array $config, string $key): ?array
    {
        return isset($config[$key]) && \is_array($config[$key]) ? $config[$key] : null;
    }

    /**
     * @param array<mixed> $config
     */
    private static function isTrue(array $config, string $key): bool
    {
        return true === ($config[$key] ?? false);
    }
}
