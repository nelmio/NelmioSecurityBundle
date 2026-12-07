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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy;

use Symfony\Component\HttpFoundation\Request;

final class PolicyManager
{
    /**
     * Returns the list of supported directives.
     *
     * Every browser gets the whole list: browsers ignore the directives they do not support.
     *
     * @return list<string>
     */
    public function getAvailableDirective(Request $request): array
    {
        return [...$this->getLevel3(), ...$this->getDraftDirectives()];
    }

    /**
     * @return list<string>
     */
    private function getLevel1(): array
    {
        return [
            'default-src',
            'connect-src',
            'font-src',
            'frame-src',
            'img-src',
            'media-src',
            'object-src',
            'sandbox',
            'script-src',
            'style-src',
            'report-uri',
        ];
    }

    /**
     * @return list<string>
     */
    private function getLevel2(): array
    {
        return array_merge($this->getLevel1(), [
            'base-uri',
            'child-src',
            'form-action',
            'frame-ancestors',
            'plugin-types',
        ]);
    }

    /**
     * @return list<string>
     */
    private function getLevel3(): array
    {
        return array_merge($this->getLevel2(), [
            'manifest-src',
            'worker-src',
            'prefetch-src',
            'report-to',
            'script-src-attr',
            'script-src-elem',
            'style-src-attr',
            'style-src-elem',
            'require-trusted-types-for',
            'trusted-types',
            'fenced-frame-src',
            'webrtc',
        ]);
    }

    /**
     * @return list<string>
     */
    private function getDraftDirectives(): array
    {
        return [
            'block-all-mixed-content',
            'upgrade-insecure-requests',
        ];
    }
}
