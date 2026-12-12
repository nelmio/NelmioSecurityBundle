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

namespace Nelmio\SecurityBundle\Tests\Listener\Fixtures;

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Symfony\Component\HttpFoundation\Response;

// The attributes stay on one line: PHP 7.4 reads them as comments
#[ContentSecurityPolicy(add: ['frame-src' => 'https://player.vimeo.com'])]
final class ClassAttributeController
{
    public function __invoke(): Response
    {
        return new Response();
    }

    #[ContentSecurityPolicy(add: ['img-src' => ['https://img.example.org', 'https://cdn.example.org']], policy: 'enforce')]
    #[ContentSecurityPolicy(set: ['upgrade-insecure-requests' => true])]
    public function show(): Response
    {
        return new Response();
    }

    #[ContentSecurityPolicy(add: ['img-src' => 'https://img.example.org'])]
    public static function showStatic(): Response
    {
        return new Response();
    }
}
