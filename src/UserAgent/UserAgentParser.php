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

namespace Nelmio\SecurityBundle\UserAgent;

use Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParserInterface;

/**
 * @deprecated since nelmio/security-bundle 3.10.0, to be removed in 4.0, with the "browser_adaptive" option it serves.
 */
final class UserAgentParser implements UserAgentParserInterface
{
    private UAFamilyParserInterface $parser;

    public function __construct(UAFamilyParserInterface $parser)
    {
        trigger_deprecation('nelmio/security-bundle', '3.10.0', 'The "%s" class is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.', self::class);

        $this->parser = $parser;
    }

    public function getBrowser(string $userAgent): string
    {
        $name = $this->parser->getUaFamily($userAgent);

        switch (true) {
            case 'chrome ' === substr($name, 0, 7):
            case 'chrome' === $name:
                return self::BROWSER_CHROME;
            case 'firefox ' === substr($name, 0, 8):
            case 'firefox' === $name:
                return self::BROWSER_FIREFOX;
            case 'opera ' === substr($name, 0, 6):
            case 'opera' === $name:
                return self::BROWSER_OPERA;
            case 'safari' === $name:
            case 'mobile safari' === $name:
                return self::BROWSER_SAFARI;

            default:
                return self::BROWSER_OTHER;
        }
    }
}
