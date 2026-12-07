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

use UAParser\Parser;

/**
 * @deprecated since nelmio/security-bundle 3.10.0, to be removed in 4.0, with the "browser_adaptive" option it serves.
 */
final class UAFamilyParser implements UAFamilyParserInterface
{
    private Parser $parser;

    public function __construct(Parser $parser)
    {
        trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The "%s" class is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.', self::class);

        $this->parser = $parser;
    }

    public function getUaFamily(string $userAgent): string
    {
        return strtolower($this->parser->parse($userAgent)->ua->family);
    }
}
