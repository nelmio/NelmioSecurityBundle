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

use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;
use Symfony\Component\HttpFoundation\Response;

final class ExternalRedirectResponseToHostAction
{
    public function __invoke(string $host): Response
    {
        return new ExternalRedirectResponse('https://'.$host.'/', [
            'example.edu',
            ['host' => 'example.com', 'subdomains' => false],
        ]);
    }
}
