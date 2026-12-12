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

namespace Nelmio\SecurityBundle\HeaderChange;

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;

/**
 * Reads the changes the attributes of the bundle make to the headers of a response, for the
 * listener that applies them and for the command that reviews them.
 *
 * @internal
 */
final class AttributeChanges
{
    /**
     * The attributes, with the name the changes they make are attributed to.
     */
    public const ATTRIBUTES = [
        ContentSecurityPolicy::class => 'ContentSecurityPolicy',
        PermissionsPolicy::class => 'PermissionsPolicy',
        FrameOptions::class => 'FrameOptions',
        ReferrerPolicy::class => 'ReferrerPolicy',
    ];

    private function __construct()
    {
    }

    /**
     * @param string $origin what carries the attribute, as the profiler shows it
     *
     * @return list<PolicyChange|HeaderChange>
     *
     * @throws \InvalidArgumentException when the attribute is invalid, with a message starting with the origin
     */
    public static function read(object $attribute, string $origin): array
    {
        try {
            return self::readChanges($attribute, $origin);
        } catch (\InvalidArgumentException $e) {
            throw new \InvalidArgumentException(\sprintf('%s: %s', $origin, $e->getMessage()), 0, $e);
        }
    }

    /**
     * @return list<PolicyChange|HeaderChange>
     */
    private static function readChanges(object $attribute, string $origin): array
    {
        if ($attribute instanceof ContentSecurityPolicy) {
            return self::readPolicyChanges($attribute, $origin);
        }

        if ($attribute instanceof PermissionsPolicy) {
            if ([] === $attribute->features) {
                throw new \InvalidArgumentException('the attribute changes nothing: give the allowlist of each feature, as "feature" => allowlist.');
            }

            $changes = [];
            foreach ($attribute->features as $feature => $allowlist) {
                $changes[] = HeaderChange::permission(self::readKey($feature, 'the allowlists are given by feature, as "feature" => allowlist.'), $allowlist, $origin);
            }

            return $changes;
        }

        if ($attribute instanceof FrameOptions) {
            return [HeaderChange::frameOptions($attribute->value, $origin)];
        }

        if ($attribute instanceof ReferrerPolicy) {
            return [HeaderChange::referrerPolicy($attribute->policies, $origin)];
        }

        return [];
    }

    /**
     * @return list<PolicyChange>
     */
    private static function readPolicyChanges(ContentSecurityPolicy $attribute, string $origin): array
    {
        if ([] === $attribute->add && [] === $attribute->set) {
            throw new \InvalidArgumentException('the attribute changes nothing: give the sources to add, or the values to set, by directive.');
        }

        $changes = [];
        foreach ($attribute->add as $directive => $sources) {
            $changes[] = PolicyChange::add(self::readKey($directive, 'the changes are given by directive, as "directive" => value.'), $sources, $attribute->policy, $origin);
        }
        foreach ($attribute->set as $directive => $value) {
            $changes[] = PolicyChange::set(self::readKey($directive, 'the changes are given by directive, as "directive" => value.'), $value, $attribute->policy, $origin);
        }

        return $changes;
    }

    /**
     * @param int|string $key
     */
    private static function readKey($key, string $message): string
    {
        if (!\is_string($key)) {
            throw new \InvalidArgumentException($message);
        }

        return $key;
    }
}
