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

use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;
use Symfony\Component\HttpFoundation\Response;

final class ContentSecurityPolicyAttributeAction
{
    // The attribute stays on one line: PHP 7.4 reads it as a comment
    #[ContentSecurityPolicy(add: ['frame-src' => 'https://player.vimeo.com'])]
    public function __invoke(): Response
    {
        return new Response('<html><body><iframe src="https://player.vimeo.com/video/1"></iframe></body></html>');
    }
}
