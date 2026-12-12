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
 * Replaces the X-Frame-Options header of the responses of a controller.
 *
 * Put on a class, it applies to each of its actions, unless the action carries one of its own.
 * The attributes are read by Symfony 6.2 and later: with an older version, a controller that
 * carries one stops with a \LogicException. Call the SecurityHeaders service instead.
 *
 * @see \Nelmio\SecurityBundle\SecurityHeaders::setFrameOptions()
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::TARGET_FUNCTION)]
final class FrameOptions
{
    public string $value;

    /**
     * @param string $value "DENY", "SAMEORIGIN", or "ALLOW" to send none
     */
    public function __construct(string $value)
    {
        $this->value = $value;
    }
}
