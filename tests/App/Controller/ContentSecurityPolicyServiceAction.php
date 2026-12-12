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

namespace Nelmio\SecurityBundle\Tests\App\Controller;

use Nelmio\SecurityBundle\SecurityHeaders;
use Symfony\Component\HttpFoundation\Response;

final class ContentSecurityPolicyServiceAction
{
    private SecurityHeaders $securityHeaders;

    public function __construct(SecurityHeaders $securityHeaders)
    {
        $this->securityHeaders = $securityHeaders;
    }

    public function __invoke(): Response
    {
        $this->securityHeaders->addCspSource('img-src', 'https://img.example.org');
        $this->securityHeaders->setCspDirective('upgrade-insecure-requests', true);

        return new Response(\sprintf('<html><body><script nonce="%s"></script></body></html>', $this->securityHeaders->getCspNonce('script')));
    }
}
