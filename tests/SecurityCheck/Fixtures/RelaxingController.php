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

namespace Nelmio\SecurityBundle\Tests\SecurityCheck\Fixtures;

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;

// The attributes stay on one line: PHP 7.4 reads them as comments
final class RelaxingController
{
    public function plain(): void
    {
    }

    #[ContentSecurityPolicy(add: ['frame-src' => 'https://player.vimeo.com'])]
    public function addSource(): void
    {
    }

    #[ContentSecurityPolicy(add: ['frame-src' => 'https://www.youtube.com', 'img-src' => 'https://cdn.example.org'])]
    public function addKnownSource(): void
    {
    }

    #[ContentSecurityPolicy(set: ['script-src' => ['self', 'unsafe-eval', 'https:']])]
    public function unsafeEval(): void
    {
    }

    #[ContentSecurityPolicy(set: ['script-src' => 'none', 'upgrade-insecure-requests' => true, 'report-uri' => '/csp-report'])]
    public function tighten(): void
    {
    }

    #[ContentSecurityPolicy(add: ['connect-src' => 'https://api.example.org'], policy: 'report')]
    public function reportOnly(): void
    {
    }

    #[ContentSecurityPolicy(add: ['script-src' => "'unsafe-inline'"])]
    public function invalid(): void
    {
    }

    #[FrameOptions('SAMEORIGIN')]
    public function sameOrigin(): void
    {
    }

    #[FrameOptions('ALLOW')]
    public function allow(): void
    {
    }

    #[FrameOptions('ALLOW')]
    #[ContentSecurityPolicy(set: ['frame-ancestors' => ['self', 'https://partner.example.org']])]
    public function allowFromPartner(): void
    {
    }

    #[FrameOptions('ALLOW')]
    #[ContentSecurityPolicy(set: ['frame-ancestors' => '*'])]
    public function allowFromAnySite(): void
    {
    }

    #[ReferrerPolicy('unsafe-url')]
    public function unsafeUrl(): void
    {
    }

    #[ReferrerPolicy(['unsafe-url', 'no-referrer'])]
    public function noReferrer(): void
    {
    }

    #[PermissionsPolicy(['camera' => ['self'], 'microphone' => ['self'], 'geolocation' => '*'])]
    #[PermissionsPolicy(['camera' => ['self', 'https://meet.example.org']])]
    public function camera(): void
    {
    }
}
