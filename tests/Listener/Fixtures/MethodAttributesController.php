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
use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;
use Symfony\Component\HttpFoundation\Response;

// The attributes stay on one line: PHP 7.4 reads them as comments
final class MethodAttributesController
{
    public function withoutAttribute(): Response
    {
        return new Response();
    }

    #[ContentSecurityPolicy(add: ['script-src' => "'unsafe-inline'"])]
    public function refusedSource(): Response
    {
        return new Response();
    }

    #[ContentSecurityPolicy]
    public function noChange(): Response
    {
        return new Response();
    }

    // @phpstan-ignore argument.type (no directive, on purpose)
    #[ContentSecurityPolicy(add: ['https://img.example.org'])]
    public function noDirective(): Response
    {
        return new Response();
    }

    #[FrameOptions('ALLOW-FROM https://partner.example.org')]
    public function allowFrom(): Response
    {
        return new Response();
    }

    #[PermissionsPolicy([])]
    public function noPermission(): Response
    {
        return new Response();
    }

    // @phpstan-ignore argument.type (no feature, on purpose)
    #[PermissionsPolicy(['self'])]
    public function noFeature(): Response
    {
        return new Response();
    }

    #[PermissionsPolicy(['camera' => ['none']])]
    public function refusedAllowlist(): Response
    {
        return new Response();
    }

    #[ReferrerPolicy('never')]
    public function unknownReferrerPolicy(): Response
    {
        return new Response();
    }

    public static function closure(): \Closure
    {
        return
            #[ContentSecurityPolicy(add: ['img-src' => 'https://img.example.org'])]
            static function (): Response {
                return new Response();
            };
    }
}
