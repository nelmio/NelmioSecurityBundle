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

namespace Nelmio\SecurityBundle\Attribute;

/**
 * Replaces the allowlists of features in the Permissions-Policy header of the responses of a
 * controller; the other features keep their configured allowlist.
 *
 * Put on a class, it applies to each of its actions, before the attributes of the action.
 * The attributes are read by Symfony 6.2 and later: with an older version, a controller that
 * carries one stops with a \LogicException. Call the SecurityHeaders service instead.
 *
 * @see \Nelmio\SecurityBundle\SecurityHeaders::setPermission()
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::TARGET_FUNCTION | \Attribute::IS_REPEATABLE)]
final class PermissionsPolicy
{
    /**
     * @var array<string, string|list<string>>
     */
    public array $features;

    /**
     * @param array<string, string|list<string>> $features the allowlist of each feature: "*", "self", "src"
     *                                                     or an origin, or a list of them; an empty list
     *                                                     disables the feature
     */
    public function __construct(array $features)
    {
        $this->features = $features;
    }
}
