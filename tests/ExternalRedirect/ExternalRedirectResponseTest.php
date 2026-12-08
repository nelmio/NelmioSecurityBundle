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

namespace Nelmio\SecurityBundle\Tests\ExternalRedirect;

use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;
use PHPUnit\Framework\TestCase;

final class ExternalRedirectResponseTest extends TestCase
{
    public function testRedirectsWithA302ByDefault(): void
    {
        $response = new ExternalRedirectResponse('https://example.org/', ['example.org']);

        $this->assertSame(302, $response->getStatusCode());
        $this->assertSame('https://example.org/', $response->getTargetUrl());
        $this->assertSame(['example.org'], $response->getAllowedHosts());
    }
}
