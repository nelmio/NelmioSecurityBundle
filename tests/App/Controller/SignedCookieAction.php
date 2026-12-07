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

use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

final class SignedCookieAction
{
    public function __invoke(): Response
    {
        $response = new Response('<html><body>Cookie set</body></html>');
        $response->headers->setCookie(Cookie::create('signed_name', 'value'));
        $response->headers->setCookie(Cookie::create('plain_name', 'value'));

        return $response;
    }
}
