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

use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;
use Symfony\Component\HttpFoundation\Response;

// The attributes stay on one line: PHP 7.4 reads them as comments
#[PermissionsPolicy(['camera' => ['self']])]
#[FrameOptions('DENY')]
#[ReferrerPolicy('no-referrer')]
final class HeaderAttributesController
{
    #[PermissionsPolicy(['microphone' => 'self', 'camera' => ['self', 'https://meet.example.org']])]
    #[FrameOptions('SAMEORIGIN')]
    public function call(): Response
    {
        return new Response();
    }

    #[ReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin'])]
    public function resetPassword(): Response
    {
        return new Response();
    }
}
