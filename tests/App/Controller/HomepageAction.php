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

use Symfony\Component\HttpFoundation\Response;

/**
 * The page of the routes that only check the headers the bundle adds.
 */
final class HomepageAction
{
    public function __invoke(): Response
    {
        return new Response("<html>\n<body>Hello world!</body>\n</html>\n");
    }
}
