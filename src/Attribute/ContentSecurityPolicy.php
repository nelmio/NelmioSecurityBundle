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
 * Changes the Content Security Policy of the responses of a controller, on top of the configuration.
 *
 * Put on a class, it applies to each of its actions, before the attributes of the action.
 * The attributes are read by Symfony 6.2 and later: with an older version, a controller that
 * carries one stops with a \LogicException. Call the SecurityHeaders service instead.
 *
 * @see \Nelmio\SecurityBundle\SecurityHeaders::addCspSource() for the sources that add accepts
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::TARGET_FUNCTION | \Attribute::IS_REPEATABLE)]
final class ContentSecurityPolicy
{
    /**
     * @var array<string, string|list<string>>
     */
    public array $add;

    /**
     * @var array<string, string|list<string>|true>
     */
    public array $set;

    public ?string $policy;

    /**
     * @param array<string, string|list<string>>      $add    sources to add, by directive
     * @param array<string, string|list<string>|true> $set    values replacing those of directives
     * @param string|null                             $policy "enforce", "report", or null for both
     */
    public function __construct(array $add = [], array $set = [], ?string $policy = null)
    {
        $this->add = $add;
        $this->set = $set;
        $this->policy = $policy;
    }
}
