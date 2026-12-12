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

use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;
use Symfony\Component\HttpFoundation\Response;

// The attributes stay on one line: PHP 7.4 reads them as comments
#[ReferrerPolicy('no-referrer')]
final class HeaderAttributesAction
{
    #[PermissionsPolicy(['camera' => ['self'], 'microphone' => ['self', 'https://meet.example.org']])]
    #[FrameOptions('SAMEORIGIN')]
    public function __invoke(): Response
    {
        return new Response('<html><body>Video call</body></html>');
    }
}
