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

use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * Lets a template change the security headers of the response it is part of. Registered
 * whether the headers it changes are configured or not, so that a reusable template keeps
 * working in an application that does not send them.
 */
final class SecurityHeadersExtension extends AbstractExtension
{
    public function getFunctions(): array
    {
        return [
            new TwigFunction('csp_add_source', [SecurityHeadersRuntime::class, 'addCspSource']),
        ];
    }
}
