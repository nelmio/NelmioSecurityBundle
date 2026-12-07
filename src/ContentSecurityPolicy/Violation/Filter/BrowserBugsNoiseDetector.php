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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Symfony\Component\HttpFoundation\Request;

final class BrowserBugsNoiseDetector implements NoiseDetectorInterface
{
    public function match(Report $report, Request $request): bool
    {
        // https://bugzilla.mozilla.org/show_bug.cgi?id=1445643
        if ('moz-extension' === $report->getUri()) {
            return true;
        }

        // https://bugzilla.mozilla.org/show_bug.cgi?id=1873553
        if ('view-source' === $report->getSourceFile()) {
            return true;
        }

        // content injected by safari, firefox & chrome extensions
        // (Chrome strips the extension URL down to a bare "chrome-extension" scheme)
        if (
            ($sourceFile = $report->getSourceFile()) !== null
            && (
                str_starts_with($sourceFile, 'safari-extension://')
                || str_starts_with($sourceFile, 'chrome-extension://')
                || 'chrome-extension' === $sourceFile
                || 'moz-extension' === $sourceFile
            )
        ) {
            return true;
        }

        return false;
    }
}
