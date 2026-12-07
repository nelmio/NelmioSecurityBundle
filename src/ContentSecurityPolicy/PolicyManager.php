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

use Nelmio\SecurityBundle\UserAgent\UserAgentParserInterface;
use Symfony\Component\HttpFoundation\Request;

final class PolicyManager
{
    private ?UserAgentParserInterface $uaParser;

    public function __construct(?UserAgentParserInterface $uaParser = null)
    {
        if (null !== $uaParser) {
            trigger_deprecation('nelmio/security-bundle', '3.10.0', 'Passing a user agent parser to "%s" is deprecated and will not be possible in 4.0: browsers ignore the CSP directives they do not support.', self::class);
        }

        $this->uaParser = $uaParser;
    }

    /**
     * Returns the list of supported directives for the current Request.
     *
     * @return list<string>
     */
    public function getAvailableDirective(Request $request): array
    {
        if (null === $this->uaParser) {
            return $this->getChromeDirectives();
        }

        $userAgent = $request->headers->get('user-agent');

        // Leaving a directive out weakens the policy, while browsers ignore the directives they do not know:
        // when in doubt, send everything.
        if (null === $userAgent) {
            return $this->getChromeDirectives();
        }

        if (UserAgentParserInterface::BROWSER_FIREFOX === $this->uaParser->getBrowser($userAgent)) {
            return $this->getFirefoxDirectives();
        }

        return $this->getChromeDirectives();
    }

    /**
     * @return list<string>
     */
    private function getChromeDirectives(): array
    {
        return [...$this->getLevel3(), ...$this->getDraftDirectives()];
    }

    /**
     * @return list<string>
     */
    private function getFirefoxDirectives(): array
    {
        return array_values(array_diff([...$this->getLevel3(), ...$this->getDraftDirectives()], [
            'block-all-mixed-content',
            'plugin-types',
        ]));
    }

    /**
     * @return list<string>
     */
    private function getLevel1(): array
    {
        static $directives = [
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

        return $directives;
    }

    /**
     * @return list<string>
     */
    private function getLevel2(): array
    {
        static $directives = null;

        if (null === $directives) {
            $directives = array_merge($this->getLevel1(), [
                'base-uri',
                'child-src',
                'form-action',
                'frame-ancestors',
                'plugin-types',
            ]);
        }

        return $directives;
    }

    /**
     * @return list<string>
     */
    private function getLevel3(): array
    {
        static $directives = null;

        if (null === $directives) {
            $directives = array_merge($this->getLevel2(), [
                'manifest-src',
                'reflected-xss',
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

        return $directives;
    }

    /**
     * @return list<string>
     */
    private function getDraftDirectives(): array
    {
        static $directives = [
            'block-all-mixed-content',
            'upgrade-insecure-requests',
        ];

        return $directives;
    }
}
