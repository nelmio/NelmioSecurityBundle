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

final class HeaderServiceAction
{
    private SecurityHeaders $securityHeaders;

    public function __construct(SecurityHeaders $securityHeaders)
    {
        $this->securityHeaders = $securityHeaders;
    }

    public function __invoke(): Response
    {
        $this->securityHeaders->setPermission('geolocation', []);
        $this->securityHeaders->setFrameOptions('ALLOW');
        $this->securityHeaders->setReferrerPolicy('same-origin');

        return new Response('<html><body>Embeddable widget</body></html>');
    }
}
