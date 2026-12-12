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

namespace Nelmio\SecurityBundle\Twig;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\SecurityHeaders;
use Twig\Extension\RuntimeExtensionInterface;
use Twig\Template;

/**
 * @internal
 */
final class SecurityHeadersRuntime implements RuntimeExtensionInterface
{
    private SecurityHeaders $securityHeaders;

    public function __construct(SecurityHeaders $securityHeaders)
    {
        $this->securityHeaders = $securityHeaders;
    }

    /**
     * @param string|list<string> $sources
     */
    public function addCspSource(string $directive, $sources, ?string $policy = null): void
    {
        $this->securityHeaders->addCspChange(PolicyChange::add($directive, $sources, $policy, self::describeTemplate()));
    }

    /**
     * Names the template calling the function, which the compiled template calls from one of its methods.
     */
    private static function describeTemplate(): string
    {
        foreach (debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT | \DEBUG_BACKTRACE_IGNORE_ARGS, 4) as $frame) {
            if (isset($frame['object']) && $frame['object'] instanceof Template) {
                return \sprintf('csp_add_source() in %s', $frame['object']->getTemplateName());
            }
        }

        return 'csp_add_source() in a template';
    }
}
