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
 * Replaces the Referrer-Policy header of the responses of a controller.
 *
 * Put on a class, it applies to each of its actions, unless the action carries one of its own.
 * The attributes are read by Symfony 6.2 and later: with an older version, a controller that
 * carries one stops with a \LogicException. Call the SecurityHeaders service instead.
 *
 * @see \Nelmio\SecurityBundle\SecurityHeaders::setReferrerPolicy()
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::TARGET_FUNCTION)]
final class ReferrerPolicy
{
    /**
     * @var string|list<string>
     */
    public $policies;

    /**
     * @param string|list<string> $policies a policy, or a list of them: the browser applies the last one it supports
     */
    public function __construct($policies)
    {
        $this->policies = $policies;
    }
}
