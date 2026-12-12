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

use Nelmio\SecurityBundle\Attribute\FrameOptions;
use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;

// The attributes stay on one line: PHP 7.4 reads them as comments
#[FrameOptions('DENY')]
#[ReferrerPolicy('unsafe-url')]
final class DenyingController
{
    #[FrameOptions('SAMEORIGIN')]
    public function __invoke(): void
    {
    }

    public function deny(): void
    {
    }
}
