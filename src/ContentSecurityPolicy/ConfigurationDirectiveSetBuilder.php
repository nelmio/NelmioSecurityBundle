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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy;

class ConfigurationDirectiveSetBuilder implements DirectiveSetBuilderInterface
{
    private const POLICY_MANAGER_DEPRECATION = 'Passing a "%s" to "%s()" is deprecated and will not be possible in 4.0: leave it out, every browser gets the whole policy.';

    private DirectiveSet $directiveSet;

    /**
     * Passing a policy manager first, as before 3.10, is deprecated: new self($policyManager, $config, $kind).
     *
     * @param array<string, mixed>|PolicyManager $config
     * @param string|array<string, mixed>        $kind
     *
     * @phpstan-param array{enforce?: array<string, mixed>, report?: array<string, mixed>}|PolicyManager $config
     * @phpstan-param 'enforce'|'report'|array{enforce?: array<string, mixed>, report?: array<string, mixed>} $kind
     * @phpstan-param 'enforce'|'report'|null $legacyKind
     */
    public function __construct($config, $kind, ?string $legacyKind = null)
    {
        if ($config instanceof PolicyManager) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', self::POLICY_MANAGER_DEPRECATION, PolicyManager::class, __METHOD__);

            $this->directiveSet = DirectiveSet::fromConfigWithPolicyManager($config, ...self::readLegacyArguments(__METHOD__, $kind, $legacyKind));

            return;
        }

        if (!\is_string($kind)) {
            throw new \InvalidArgumentException(\sprintf('%s() expects the kind of policy, "enforce" or "report", as second argument.', __METHOD__));
        }

        $this->directiveSet = DirectiveSet::fromConfig($config, $kind);
    }

    public function buildDirectiveSet(): DirectiveSet
    {
        return $this->directiveSet;
    }

    /**
     * Passing a policy manager first, as before 3.10, is deprecated: create($policyManager, $config, $kind).
     *
     * @param array<string, mixed>|PolicyManager $config
     * @param string|array<string, mixed>        $kind
     *
     * @phpstan-param array{enforce?: array<string, mixed>, report?: array<string, mixed>}|PolicyManager $config
     * @phpstan-param 'enforce'|'report'|array{enforce?: array<string, mixed>, report?: array<string, mixed>} $kind
     * @phpstan-param 'enforce'|'report'|null $legacyKind
     */
    public static function create($config, $kind, ?string $legacyKind = null): self
    {
        if ($config instanceof PolicyManager) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', self::POLICY_MANAGER_DEPRECATION, PolicyManager::class, __METHOD__);

            return self::createWithPolicyManager($config, ...self::readLegacyArguments(__METHOD__, $kind, $legacyKind));
        }

        return new self($config, $kind);
    }

    /**
     * Builds the policy of browser_adaptive, whose option reports the deprecation.
     *
     * @internal
     *
     * @phpstan-param array{enforce?: array<string, mixed>, report?: array<string, mixed>} $config
     * @phpstan-param 'enforce'|'report' $kind
     */
    public static function createWithPolicyManager(PolicyManager $policyManager, array $config, string $kind): self
    {
        $builder = new self($config, $kind);
        $builder->directiveSet = DirectiveSet::fromConfigWithPolicyManager($policyManager, $config, $kind);

        return $builder;
    }

    /**
     * @param string|array<string, mixed> $config
     *
     * @phpstan-param 'enforce'|'report'|array{enforce?: array<string, mixed>, report?: array<string, mixed>} $config
     * @phpstan-param 'enforce'|'report'|null $kind
     *
     * @return array{array{enforce?: array<string, mixed>, report?: array<string, mixed>}, 'enforce'|'report'}
     */
    private static function readLegacyArguments(string $method, $config, ?string $kind): array
    {
        if (!\is_array($config) || null === $kind) {
            throw new \InvalidArgumentException(\sprintf('%s() expects the configuration and the kind of policy after the policy manager.', $method));
        }

        return [$config, $kind];
    }
}
