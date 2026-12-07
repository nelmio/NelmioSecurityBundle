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

namespace Nelmio\SecurityBundle\UserAgent\UAFamilyParser;

/**
 * @deprecated since nelmio/security-bundle 3.10.0, to be removed in 4.0, with the "browser_adaptive" option it serves.
 */
interface UAFamilyParserInterface
{
    public function getUaFamily(string $userAgent): string;
}
