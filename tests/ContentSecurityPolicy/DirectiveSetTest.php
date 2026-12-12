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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy;

use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParser;
use Nelmio\SecurityBundle\UserAgent\UserAgentParser;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use UAParser\Parser;

class DirectiveSetTest extends TestCase
{
    private const UA_CHROME = 'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36';
    private const UA_SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12) AppleWebKit/602.1.18 (KHTML, like Gecko) Version/9.2 Safari/602.1.18';
    private const UA_SAFARI_MACOS = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.5 Safari/605.1.15';
    private const UA_SAFARI_IOS = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.5 Mobile/15E148 Safari/604.1';
    private const UA_FIREFOX = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.11; rv:45.0) Gecko/20100101 Firefox/45.0';
    private const UA_OPERA = 'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/46.0.2490.86 Safari/537.36 OPR/33.0.1990.115';
    private const UA_IE = 'Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko';
    private const UA_FIREFOX_RECENT = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:150.0) Gecko/20100101 Firefox/150.0';

    /**
     * @dataProvider provideVariousConfig
     *
     * @param array<string, list<string>|true> $directives
     *
     * @group legacy
     */
    public function testFromConfig(string $expected, string $ua, array $directives): void
    {
        $ds = DirectiveSet::fromConfig($this->createPolicyManager(), ['enforce' => array_merge(['level1_fallback' => true], $directives)], 'enforce');

        $request = new Request();
        $request->headers->set('user-agent', $ua);
        $this->assertSame($expected, $ds->buildHeaderValue($request));
    }

    public static function provideVariousConfig(): array
    {
        return [
            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'block-all-mixed-content; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'manifest-src manifest.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'upgrade-insecure-requests; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_CHROME,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'manifest-src' => ['manifest.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => true,
                    'upgrade-insecure-requests' => true,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'manifest-src manifest.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'upgrade-insecure-requests; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_FIREFOX,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'manifest-src' => ['manifest.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => true,
                    'upgrade-insecure-requests' => true,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'block-all-mixed-content; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'upgrade-insecure-requests; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_IE,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => true,
                    'upgrade-insecure-requests' => true,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'block-all-mixed-content; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'manifest-src media.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'upgrade-insecure-requests; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_OPERA,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'manifest-src' => ['media.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => true,
                    'upgrade-insecure-requests' => true,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'block-all-mixed-content; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'upgrade-insecure-requests; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_SAFARI,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => true,
                    'upgrade-insecure-requests' => true,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'; '.
                'report-to csp-endpoint',
                self::UA_CHROME,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'report-to' => 'csp-endpoint',
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                    'block-all-mixed-content' => false,
                    'upgrade-insecure-requests' => false,
                ],
            ],

            [
                'default-src example.org \'self\'; '.
                'base-uri base-uri.example.org \'self\'; '.
                'child-src child-src.example.org \'self\'; '.
                'connect-src connect.example.org \'self\'; '.
                'font-src font.example.org \'self\'; '.
                'form-action form-action.example.org \'self\'; '.
                'frame-ancestors frame-ancestors.example.org \'self\'; '.
                'frame-src frame.example.org \'self\'; '.
                'img-src img.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
                'plugin-types application/shockwave-flash; '.
                'script-src script.example.org \'self\'; '.
                'style-src style.example.org \'self\'; '.
                'report-uri http://report-uri; '.
                'worker-src worker.example.com \'self\'',
                self::UA_CHROME,
                [
                    'default-src' => ['example.org', "'self'"],
                    'script-src' => ['script.example.org', "'self'"],
                    'object-src' => ['object.example.org', "'self'"],
                    'style-src' => ['style.example.org', "'self'"],
                    'img-src' => ['img.example.org', "'self'"],
                    'media-src' => ['media.example.org', "'self'"],
                    'frame-src' => ['frame.example.org', "'self'"],
                    'font-src' => ['font.example.org', "'self'"],
                    'connect-src' => ['connect.example.org', "'self'"],
                    'worker-src' => ['worker.example.com', "'self'"],
                    'report-uri' => ['http://report-uri'],
                    'base-uri' => ['base-uri.example.org', "'self'"],
                    'child-src' => ['child-src.example.org', "'self'"],
                    'form-action' => ['form-action.example.org', "'self'"],
                    'frame-ancestors' => ['frame-ancestors.example.org', "'self'"],
                    'plugin-types' => ['application/shockwave-flash'],
                ],
            ],

            [
                'default-src \'none\'; '.
                'base-uri \'none\'; '.
                'form-action \'none\'; '.
                'plugin-types \'none\'',
                self::UA_CHROME,
                [
                    'default-src' => ['none'],
                    'plugin-types' => ['none'],
                    'base-uri' => ['none'],
                    'form-action' => ['none'],
                ],
            ],
            [
                'default-src \'none\'; '.
                'report-uri /csp/report1 /csp/report2',
                self::UA_CHROME,
                [
                    'default-src' => ['none'],
                    'report-uri' => ['/csp/report1', '/csp/report2'],
                ],
            ],
            'level 3 directives' => [
                'default-src \'self\'; '.
                'sandbox allow-scripts allow-forms; '.
                'script-src \'self\' \'strict-dynamic\'; '.
                'script-src-attr \'none\'; '.
                'script-src-elem \'self\' cdn.example.org; '.
                'style-src-attr \'unsafe-hashes\' \'sha256-abc\'; '.
                'style-src-elem \'self\' fonts.example.org; '.
                'require-trusted-types-for \'script\'; '.
                'trusted-types default my-policy \'allow-duplicates\'; '.
                'fenced-frame-src ads.example.org; '.
                'webrtc \'block\'',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'sandbox' => ['allow-scripts', 'allow-forms'],
                    'script-src' => ["'self'", 'strict-dynamic'],
                    'script-src-elem' => ["'self'", 'cdn.example.org'],
                    'script-src-attr' => ['none'],
                    'style-src-elem' => ["'self'", 'fonts.example.org'],
                    'style-src-attr' => ['unsafe-hashes', "'sha256-abc'"],
                    'require-trusted-types-for' => ['script'],
                    'trusted-types' => ['default', 'my-policy', 'allow-duplicates'],
                    'fenced-frame-src' => ['ads.example.org'],
                    'webrtc' => ['block'],
                ],
            ],
            'sandbox without token' => [
                'default-src \'self\'; sandbox',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'sandbox' => true,
                ],
            ],
            'sandbox disabled' => [
                'default-src \'self\'',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'sandbox' => false,
                ],
            ],
            'level 3 directives identical to their fallback are omitted' => [
                'default-src \'self\'; '.
                'child-src \'self\' frames.example.org; '.
                'script-src \'self\' scripts.example.org; '.
                'style-src \'self\' styles.example.org',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'child-src' => ["'self'", 'frames.example.org'],
                    'frame-src' => ["'self'", 'frames.example.org'],
                    'worker-src' => ["'self'", 'frames.example.org'],
                    'script-src' => ["'self'", 'scripts.example.org'],
                    'script-src-elem' => ["'self'", 'scripts.example.org'],
                    'script-src-attr' => ["'self'", 'scripts.example.org'],
                    'style-src' => ["'self'", 'styles.example.org'],
                    'style-src-elem' => ["'self'", 'styles.example.org'],
                    'style-src-attr' => ["'self'", 'styles.example.org'],
                ],
            ],
            'worker-src falls back to script-src when child-src is not set' => [
                'default-src \'self\'; '.
                'frame-src \'self\' frames.example.org; '.
                'script-src \'self\' scripts.example.org',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'frame-src' => ["'self'", 'frames.example.org'],
                    'worker-src' => ["'self'", 'scripts.example.org'],
                    'script-src' => ["'self'", 'scripts.example.org'],
                ],
            ],
            'a directive equal to default-src but different from its direct fallback is kept' => [
                'default-src \'self\'; '.
                'child-src frames.example.org; '.
                'frame-src \'self\'',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'child-src' => ['frames.example.org'],
                    'frame-src' => ["'self'"],
                ],
            ],
            // worker-src falls back to child-src, then to script-src, before default-src
            'worker-src equal to default-src is kept when child-src is set' => [
                'default-src \'self\'; '.
                'child-src frames.example.org; '.
                'worker-src \'self\'',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'child-src' => ['frames.example.org'],
                    'worker-src' => ["'self'"],
                ],
            ],
            'worker-src equal to default-src is kept when script-src is set' => [
                'default-src \'self\'; '.
                'script-src \'self\' scripts.example.org; '.
                'worker-src \'self\'',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'script-src' => ["'self'", 'scripts.example.org'],
                    'worker-src' => ["'self'"],
                ],
            ],
            'frame-src and worker-src equal to default-src are left out when nothing is set in between' => [
                'default-src \'self\'; '.
                'img-src img.example.org',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'frame-src' => ["'self'"],
                    'img-src' => ['img.example.org'],
                    'worker-src' => ["'self'"],
                ],
            ],
            'the other directives equal to default-src are left out whatever child-src and script-src are' => [
                'default-src \'self\'; '.
                'child-src frames.example.org; '.
                'script-src \'self\' scripts.example.org',
                self::UA_CHROME,
                [
                    'default-src' => ["'self'"],
                    'child-src' => ['frames.example.org'],
                    'connect-src' => ["'self'"],
                    'img-src' => ["'self'"],
                    'script-src' => ["'self'", 'scripts.example.org'],
                    'style-src' => ["'self'"],
                ],
            ],
        ];
    }

    /**
     * With browser_adaptive enabled, Safari gets the CSP Level 2 and 3 directives it supports,
     * as Chrome and Firefox do.
     *
     * @see https://github.com/nelmio/NelmioSecurityBundle/issues/395
     *
     * @dataProvider provideModernBrowsers
     *
     * @group legacy
     */
    public function testModernBrowsersGetTheLevel2And3Directives(string $userAgent): void
    {
        $directiveSet = DirectiveSet::fromConfig($this->createPolicyManager(), ['enforce' => [
            'level1_fallback' => false,
            'default-src' => ["'self'"],
            'script-src' => ["'self'"],
            'script-src-elem' => ["'self'", 'cdn.example.org'],
            'worker-src' => ["'self'", 'blob:'],
            'frame-ancestors' => ["'none'"],
            'base-uri' => ["'self'"],
            'form-action' => ["'self'"],
            'upgrade-insecure-requests' => true,
            'report-to' => 'csp-endpoint',
        ]], 'enforce');

        $request = new Request();
        $request->headers->set('user-agent', $userAgent);

        $this->assertSame(
            "default-src 'self'; ".
            "base-uri 'self'; ".
            "form-action 'self'; ".
            "frame-ancestors 'none'; ".
            "script-src-elem 'self' cdn.example.org; ".
            'upgrade-insecure-requests; '.
            "worker-src 'self' blob:; ".
            'report-to csp-endpoint',
            $directiveSet->buildHeaderValue($request)
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideModernBrowsers(): array
    {
        return [
            'Safari on macOS' => [self::UA_SAFARI_MACOS],
            'Safari on iOS' => [self::UA_SAFARI_IOS],
            'Chrome' => [self::UA_CHROME],
            'Firefox' => [self::UA_FIREFOX],
        ];
    }

    /**
     * @dataProvider provideConfigAndSignatures
     *
     * @param array<string, list<string>> $signatures
     *
     * @phpstan-param array<string, array{
     *     enforce?: array<string, mixed>,
     *     report?: array<string, mixed>,
     * }> $config
     */
    public function testBuildHeaderValueWithInlineSignatures(string $expected, array $config, array $signatures): void
    {
        $directive = DirectiveSet::fromConfig($config, 'enforce');
        $this->assertSame($expected, $directive->buildHeaderValue(new Request(), $signatures));
    }

    /**
     * A policy left out of the configuration can still get directives at runtime, through its directive set
     * builder: they get the CSP Level 1 fallback, as those of a configured policy do by default.
     */
    public function testAPolicyLeftOutOfTheConfigurationKeepsTheLevel1Fallback(): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => ['level1_fallback' => true, 'default-src' => ["'self'"]]], 'report');
        $directiveSet->setDirective('script-src', "'self'");

        $this->assertSame("script-src 'self' 'unsafe-inline' 'sha-1'", $directiveSet->buildHeaderValue(new Request(), ['script-src' => ['sha-1']]));
    }

    public static function provideConfigAndSignatures(): array
    {
        return [
            [
                'default-src \'self\'; script-src \'self\' \'unsafe-inline\' \'sha-1\'; style-src \'self\' \'unsafe-inline\' \'sha2\'',
                [
                    'enforce' => [
                        'level1_fallback' => true,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'", "'unsafe-inline'"],
                        'style-src' => [],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            [
                'default-src yolo; script-src yolo \'unsafe-inline\' \'sha-1\'; style-src yolo \'unsafe-inline\' \'sha2\'',
                [
                    'enforce' => [
                        'level1_fallback' => true,
                        'default-src' => ['yolo'],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            [
                'default-src \'self\'; script-src \'self\' \'unsafe-inline\' \'sha-1\'; style-src \'self\' \'unsafe-inline\' \'sha2\'',
                [
                    'enforce' => [
                        'level1_fallback' => true,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                        'style-src' => [],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            [
                'default-src \'self\'; script-src \'self\' \'sha-1\'; style-src \'self\' \'sha2\'',
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                        'style-src' => [],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            'signatures are repeated on script-src-elem and style-src-elem' => [
                'default-src \'self\'; '.
                'script-src \'self\' \'sha-1\'; '.
                'script-src-attr \'none\'; '.
                'script-src-elem \'self\' cdn.example.org \'sha-1\'; '.
                'style-src \'self\' \'sha2\'; '.
                'style-src-attr \'none\'; '.
                'style-src-elem \'self\' fonts.example.org \'sha2\'',
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                        'script-src-elem' => ["'self'", 'cdn.example.org'],
                        'script-src-attr' => ['none'],
                        'style-src' => ["'self'"],
                        'style-src-elem' => ["'self'", 'fonts.example.org'],
                        'style-src-attr' => ['none'],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            'signatures are repeated on -elem directives with level 1 fallback' => [
                'default-src \'self\'; '.
                'script-src \'self\' \'unsafe-inline\' \'nonce-abc\'; '.
                'script-src-elem \'self\' cdn.example.org \'unsafe-inline\' \'nonce-abc\'',
                [
                    'enforce' => [
                        'level1_fallback' => true,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                        'script-src-elem' => ["'self'", 'cdn.example.org'],
                    ],
                ],
                [
                    'script-src' => ['nonce-abc'],
                ],
            ],
            'signatures are repeated on -elem directives derived from default-src' => [
                'default-src \'self\'; '.
                'script-src-elem \'self\' cdn.example.org \'nonce-abc\'; '.
                'script-src \'self\' \'nonce-abc\'',
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src-elem' => ["'self'", 'cdn.example.org'],
                    ],
                ],
                [
                    'script-src' => ['nonce-abc'],
                ],
            ],
            'strict-dynamic with nonce' => [
                'default-src \'self\'; base-uri \'none\'; object-src \'none\'; script-src \'strict-dynamic\' \'nonce-abc\'',
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src' => ['strict-dynamic'],
                        'object-src' => ['none'],
                        'base-uri' => ['none'],
                    ],
                ],
                [
                    'script-src' => ['nonce-abc'],
                ],
            ],
            'signatures add no script-src nor style-src without a default-src to restrict them' => [
                "img-src 'self'",
                [
                    'enforce' => [
                        'level1_fallback' => true,
                        'img-src' => ["'self'"],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            'signatures do not restrict inline code a default-src allows' => [
                "default-src 'self' 'unsafe-inline'",
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'", "'unsafe-inline'"],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'style-src' => ['sha2'],
                ],
            ],
            'signatures given for script-src-elem are kept along the script-src ones' => [
                "default-src 'self'; script-src 'self' 'sha-1'; script-src-elem 'self' 'sha-elem' 'sha-1'",
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                        'script-src-elem' => ["'self'"],
                    ],
                ],
                [
                    'script-src' => ['sha-1'],
                    'script-src-elem' => ['sha-elem'],
                ],
            ],
            'script-src-elem gets no signature when no script has one' => [
                "default-src 'self'; script-src-elem 'self' cdn.example.org; style-src 'self' 'sha2'",
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src-elem' => ["'self'", 'cdn.example.org'],
                        'style-src' => ["'self'"],
                    ],
                ],
                [
                    'style-src' => ['sha2'],
                ],
            ],
            'a signature is sent once' => [
                "default-src 'self'; script-src 'self' 'sha-1'",
                [
                    'enforce' => [
                        'level1_fallback' => false,
                        'default-src' => ["'self'"],
                        'script-src' => ["'self'"],
                    ],
                ],
                [
                    'script-src' => ['sha-1', 'sha-1'],
                ],
            ],
        ];
    }

    /**
     * With browser_adaptive enabled, Firefox gets child-src, which it supports since version 45,
     * and still not the directives it does not support.
     *
     * @dataProvider provideChildSrcConfig
     *
     * @param array<string, list<string>|true> $directives
     *
     * @group legacy
     */
    public function testFirefoxGetsChildSrc(string $expected, string $userAgent, array $directives): void
    {
        $directiveSet = DirectiveSet::fromConfig($this->createPolicyManager(), ['enforce' => ['level1_fallback' => false] + $directives], 'enforce');

        $request = new Request();
        $request->headers->set('user-agent', $userAgent);

        $this->assertSame($expected, $directiveSet->buildHeaderValue($request));
    }

    /**
     * @return array<string, array{string, string, array<string, list<string>|true>}>
     */
    public static function provideChildSrcConfig(): array
    {
        $childSrc = [
            'default-src' => ["'self'"],
            'child-src' => ["'none'"],
        ];
        // worker-src is left out of the header because it is identical to child-src, its fallback
        $workerSrcSameAsChildSrc = $childSrc + [
            'worker-src' => ["'none'"],
        ];

        return [
            'Firefox, child-src' => ["default-src 'self'; child-src 'none'", self::UA_FIREFOX_RECENT, $childSrc],
            'Firefox, worker-src identical to child-src' => ["default-src 'self'; child-src 'none'", self::UA_FIREFOX_RECENT, $workerSrcSameAsChildSrc],
            'Chrome, child-src' => ["default-src 'self'; child-src 'none'", self::UA_CHROME, $childSrc],
            'Chrome, worker-src identical to child-src' => ["default-src 'self'; child-src 'none'", self::UA_CHROME, $workerSrcSameAsChildSrc],
            'Firefox, unsupported directives are still left out' => ["default-src 'self'", self::UA_FIREFOX_RECENT, [
                'default-src' => ["'self'"],
                'block-all-mixed-content' => true,
                'plugin-types' => ['application/pdf'],
            ]],
        ];
    }

    /**
     * Up to 3.9, a directive set to true was sent without a value whatever its type. It still is,
     * with a deprecation, until 4.0 refuses it.
     *
     * @group legacy
     *
     * @dataProvider provideValueDirectivesSetToTrue
     */
    public function testSettingAValueDirectiveToTrueIsDeprecated(string $name, string $hint): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet, $name): void {
            $directiveSet->setDirective($name, true);
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: Setting the "%s" CSP directive to true, which sends it without a value, is deprecated and will throw an exception in 4.0: %s.', $name, $hint),
        ], $deprecations);
        $this->assertTrue($directiveSet->getDirective($name));
        $this->assertSame($name, $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideValueDirectivesSetToTrue(): array
    {
        return [
            'source list' => ['script-src', 'set it to "\'none\'" instead, which allows nothing as well'],
            'reporting group' => ['report-to', 'give it a value'],
        ];
    }

    /**
     * @group legacy
     */
    public function testSetDirectivesKeepsAValueDirectiveSetToTrue(): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirectives(['default-src' => "'self'", 'img-src' => true]);
        });

        $this->assertCount(1, $deprecations);
        $this->assertStringContainsString('Setting the "img-src" CSP directive to true', $deprecations[0]);
        $this->assertSame("default-src 'self'; img-src", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * The configuration reports a directive set to true once, when the container is built:
     * the directive set made from it sends the directive as before, without reporting it again.
     */
    public function testValueDirectiveSetToTrueInTheConfigurationIsStillSent(): void
    {
        $directiveSet = null;

        $deprecations = $this->collectDeprecations(static function () use (&$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig(['enforce' => [
                'level1_fallback' => false,
                'default-src' => ['self'],
                'report-to' => true,
            ]], 'enforce');
        });

        $this->assertSame([], $deprecations);
        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $this->assertSame("default-src 'self'; report-to", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * A ";" starts another directive and a "," another policy: a value holding one says more than its directive.
     * It is still sent as in 3.9, with a deprecation.
     *
     * @group legacy
     *
     * @dataProvider provideValuesWithASeparator
     */
    public function testValueWithASeparatorIsDeprecated(string $name, string $value): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet, $name, $value): void {
            $directiveSet->setDirective($name, $value);
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: A ";", a "," or a line break in the value of the "%s" CSP directive is deprecated and will throw an exception in 4.0: ";" starts another directive and "," another policy. Set each directive on its own, and percent-encode these characters in a URL.', $name),
        ], $deprecations);
        $this->assertSame($value, $directiveSet->getDirective($name));
        $this->assertSame($name.' '.$value, $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideValuesWithASeparator(): array
    {
        return [
            'another directive' => ['img-src', "'self' https://tenant.example; script-src *"],
            'another policy' => ['script-src', "'self', default-src *"],
            'line feed' => ['img-src', "'self'\nhttps://tenant.example"],
            'carriage return' => ['img-src', "'self'\rhttps://tenant.example"],
            'report-uri' => ['report-uri', '/csp/report?a=1;b=2'],
            'report-to' => ['report-to', 'csp-endpoint; script-src *'],
            'trailing separator' => ['default-src', "'self';"],
        ];
    }

    /**
     * @group legacy
     */
    public function testSetDirectivesReportsTheValuesWithASeparator(): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirectives(['default-src' => "'self'", 'img-src' => '*; script-src *']);
        });

        $this->assertCount(1, $deprecations);
        $this->assertStringContainsString('in the value of the "img-src" CSP directive', $deprecations[0]);
    }

    /**
     * @dataProvider provideValuesWithoutSeparator
     *
     * @param string|true $value
     */
    public function testNoDeprecationForAValueWithoutSeparator(string $name, $value, string $expectedHeader): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet, $name, $value): void {
            $directiveSet->setDirective($name, $value);
        });

        $this->assertSame([], $deprecations);
        $this->assertSame($expectedHeader, $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @return array<string, array{string, string|true, string}>
     */
    public static function provideValuesWithoutSeparator(): array
    {
        return [
            'source list' => ['script-src', "'self' https://cdn.example.com:443/js/ 'nonce-abc+/=' 'sha256-abc+/=' data: wss://*.example.com", "script-src 'self' https://cdn.example.com:443/js/ 'nonce-abc+/=' 'sha256-abc+/=' data: wss://*.example.com"],
            'encoded separators in a URL' => ['report-uri', '/csp/report?a=1%3Bb=2%2Cc', 'report-uri /csp/report?a=1%3Bb=2%2Cc'],
            'several report URLs' => ['report-uri', '/csp/report https://report.example.com/csp?a=b&c=d', 'report-uri /csp/report https://report.example.com/csp?a=b&c=d'],
            'tab between sources' => ['img-src', "'self'\thttps://tenant.example", "img-src 'self'\thttps://tenant.example"],
            'no value' => ['upgrade-insecure-requests', true, 'upgrade-insecure-requests'],
            'sandbox without value' => ['sandbox', true, 'sandbox'],
            'empty value' => ['img-src', '', ''],
        ];
    }

    /**
     * The configuration reports these values once, when the container is built:
     * the directive set made from it sends them as before, without reporting them again.
     */
    public function testValueWithASeparatorInTheConfigurationIsStillSent(): void
    {
        $directiveSet = null;

        $deprecations = $this->collectDeprecations(static function () use (&$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig(['enforce' => [
                'level1_fallback' => false,
                'default-src' => ["'self'; script-src *"],
            ]], 'enforce');
        });

        $this->assertSame([], $deprecations);
        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $this->assertSame("default-src 'self'; script-src *", $directiveSet->buildHeaderValue(new Request()));
    }

    public function testNoDeprecationForTheDirectivesThatTakeNoValue(): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirective('sandbox', true);
            $directiveSet->setDirective('upgrade-insecure-requests', true);
            $directiveSet->setDirective('script-src', "'self'");
        });

        $this->assertSame([], $deprecations);
        $this->assertSame("sandbox; upgrade-insecure-requests; script-src 'self'", $directiveSet->buildHeaderValue(new Request()));
    }

    public function testSandboxCanBeSetWithoutValue(): void
    {
        $directiveSet = new DirectiveSet();
        $directiveSet->setDirective('sandbox', true);

        $this->assertTrue($directiveSet->getDirective('sandbox'));
        $this->assertSame('sandbox', $directiveSet->buildHeaderValue(new Request()));
    }

    public function testUnknownDirectiveIsRejected(): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unknown CSP directive name: navigate-to');

        $directiveSet->setDirective('navigate-to', "'self'");
    }

    /**
     * @group legacy
     *
     * @dataProvider provideDeprecatedDirectives
     */
    public function testSettingADeprecatedDirectiveIsDeprecated(string $name, string $value, string $reason): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet, $name, $value): void {
            $directiveSet->setDirective($name, $value);
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The "%s" CSP directive is deprecated and will be removed in 4.0: %s.', $name, $reason),
        ], $deprecations);
        // The directive is still sent until its removal
        $this->assertSame($name.' '.$value, $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @group legacy
     */
    public function testSettingBlockAllMixedContentIsDeprecated(): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirective('block-all-mixed-content', true);
        });

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "block-all-mixed-content" CSP directive is deprecated and will be removed in 4.0: it is obsolete and browsers block or upgrade mixed content on their own, use "upgrade-insecure-requests".',
        ], $deprecations);
        // The directive is still sent until its removal
        $this->assertSame('block-all-mixed-content', $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function provideDeprecatedDirectives(): array
    {
        return [
            'plugin-types' => ['plugin-types', 'application/pdf', 'it was removed from the Content Security Policy specification and browsers ignore it, use "object-src" to restrict plugins'],
            'prefetch-src' => ['prefetch-src', "'self'", 'it was removed from the Content Security Policy specification before browsers implemented it'],
        ];
    }

    /**
     * @group legacy
     */
    public function testSetDirectivesReportsTheDeprecatedDirectives(): void
    {
        $directiveSet = new DirectiveSet();

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirectives(['default-src' => "'self'", 'plugin-types' => 'application/pdf']);
        });

        $this->assertCount(1, $deprecations);
        $this->assertStringContainsString('The "plugin-types" CSP directive is deprecated', $deprecations[0]);
    }

    /**
     * 4.0 refuses the name of a removed directive, whatever the call: clearing or reading one must
     * be reported as well, or the code doing it breaks on 4.0 without a warning.
     *
     * @group legacy
     *
     * @dataProvider provideCallsClearingOrReadingADeprecatedDirective
     */
    public function testClearingOrReadingADeprecatedDirectiveIsDeprecated(string $name, string $call, string $reason): void
    {
        $directiveSet = new DirectiveSet();
        $result = null;

        $deprecations = $this->collectDeprecations(static function () use ($directiveSet, $name, $call, &$result): void {
            if ('get' === $call) {
                $result = $directiveSet->getDirective($name);
            } elseif ('set false' === $call) {
                // Not in the documented types, but what turns a directive without value off
                // @phpstan-ignore argument.type
                $directiveSet->setDirective($name, false);
            } else {
                $directiveSet->setDirective($name, '');
            }
        });

        $this->assertSame([
            \sprintf('Since nelmio/security-bundle 3.10.0: The "%s" CSP directive is deprecated and will be removed in 4.0: %s.', $name, $reason),
        ], $deprecations);
        // The behavior does not change until the removal
        $this->assertSame('get' === $call ? '' : null, $result);
        $this->assertSame('', $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function provideCallsClearingOrReadingADeprecatedDirective(): iterable
    {
        $pluginTypes = 'it was removed from the Content Security Policy specification and browsers ignore it, use "object-src" to restrict plugins';
        $prefetchSrc = 'it was removed from the Content Security Policy specification before browsers implemented it';
        $blockAllMixedContent = 'it is obsolete and browsers block or upgrade mixed content on their own, use "upgrade-insecure-requests"';

        yield 'plugin-types cleared' => ['plugin-types', 'set empty', $pluginTypes];
        yield 'plugin-types read' => ['plugin-types', 'get', $pluginTypes];
        yield 'prefetch-src cleared' => ['prefetch-src', 'set empty', $prefetchSrc];
        yield 'prefetch-src read' => ['prefetch-src', 'get', $prefetchSrc];
        yield 'block-all-mixed-content set to false' => ['block-all-mixed-content', 'set false', $blockAllMixedContent];
        yield 'block-all-mixed-content cleared' => ['block-all-mixed-content', 'set empty', $blockAllMixedContent];
        yield 'block-all-mixed-content read' => ['block-all-mixed-content', 'get', $blockAllMixedContent];
    }

    public function testNoDeprecationForTheDirectivesThatStay(): void
    {
        $directiveSet = new DirectiveSet();

        $this->assertSame([], $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirective('upgrade-insecure-requests', true);
            $directiveSet->setDirective('object-src', "'none'");
            $directiveSet->setDirective('script-src', '');
            $directiveSet->getDirective('object-src');
            $directiveSet->getDirective('script-src');
        }));
        $this->assertSame("upgrade-insecure-requests; object-src 'none'", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * The configuration reports the deprecated options once, when the container is built:
     * the directive set made from it must not report them again at each request.
     */
    public function testNoDeprecationFromConfig(): void
    {
        $directiveSet = null;

        $deprecations = $this->collectDeprecations(static function () use (&$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig(['enforce' => [
                'level1_fallback' => false,
                'plugin-types' => ['application/pdf'],
                'prefetch-src' => ['self'],
                'block-all-mixed-content' => true,
            ]], 'enforce');
        });

        $this->assertSame([], $deprecations);
        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $this->assertSame("block-all-mixed-content; plugin-types application/pdf; prefetch-src 'self'", $directiveSet->buildHeaderValue(new Request()));
    }

    public function testReadingAnUnknownDirectiveIsRejected(): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unknown CSP directive name: scripts-src');

        $directiveSet->getDirective('scripts-src');
    }

    public function testTheLevel1FallbackIsOnUnlessTurnedOff(): void
    {
        $directiveSet = new DirectiveSet();
        $directiveSet->setDirectives(['default-src' => "'self'", 'script-src' => "'self'"]);

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'sha-1'",
            $directiveSet->buildHeaderValue(new Request(), ['script-src' => ['sha-1']])
        );

        $directiveSet->setLevel1Fallback(false);

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'sha-1'",
            $directiveSet->buildHeaderValue(new Request(), ['script-src' => ['sha-1']])
        );
    }

    public function testADirectiveSetNeedsNoPolicyManager(): void
    {
        $header = null;

        $this->assertSame([], $this->collectDeprecations(static function () use (&$header): void {
            $directiveSet = new DirectiveSet();
            $directiveSet->setDirectives(['default-src' => "'self'", 'webrtc' => "'block'", 'upgrade-insecure-requests' => true]);
            $header = $directiveSet->buildHeaderValue(new Request());
        }));

        $this->assertSame("default-src 'self'; webrtc 'block'; upgrade-insecure-requests", $header);
    }

    public function testFromConfigNeedsNoPolicyManager(): void
    {
        $directiveSet = null;

        $this->assertSame([], $this->collectDeprecations(static function () use (&$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig(['enforce' => [
                'level1_fallback' => false,
                'default-src' => ['self'],
                'script-src-elem' => ['self'],
                'fenced-frame-src' => ['https://ads.example.org'],
                'webrtc' => ['block'],
                'upgrade-insecure-requests' => true,
            ]], 'enforce');
        }));

        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $this->assertSame(
            "default-src 'self'; upgrade-insecure-requests; fenced-frame-src https://ads.example.org; webrtc 'block'",
            $directiveSet->buildHeaderValue(new Request())
        );
    }

    /**
     * @group legacy
     */
    public function testPassingAPolicyManagerToTheConstructorIsDeprecated(): void
    {
        $policyManager = $this->createDeprecatedPolicyManager();
        $directiveSet = null;

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Passing a "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" to "Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet::__construct()" is deprecated and will not be possible in 4.0: leave it out, every browser gets the whole policy.',
        ], $this->collectDeprecations(static function () use ($policyManager, &$directiveSet): void {
            $directiveSet = new DirectiveSet($policyManager);
        }));

        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $directiveSet->setDirective('default-src', "'self'");
        $this->assertSame("default-src 'self'", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * @group legacy
     */
    public function testPassingAPolicyManagerToFromConfigIsDeprecated(): void
    {
        $policyManager = $this->createDeprecatedPolicyManager();
        $directiveSet = null;

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Passing a "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" to "Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet::fromConfig()" is deprecated and will not be possible in 4.0: leave it out, every browser gets the whole policy.',
        ], $this->collectDeprecations(static function () use ($policyManager, &$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig($policyManager, ['enforce' => [
                'level1_fallback' => false,
                'default-src' => ['self'],
                'webrtc' => ['block'],
            ]], 'enforce');
        }));

        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);
        $this->assertSame("default-src 'self'; webrtc 'block'", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * A policy manager with a user agent parser still adapts the policy until 4.0.
     *
     * @group legacy
     */
    public function testADeprecatedPolicyManagerStillAdaptsThePolicy(): void
    {
        $policyManager = $this->createPolicyManager();
        $directiveSet = null;

        $this->collectDeprecations(static function () use ($policyManager, &$directiveSet): void {
            $directiveSet = DirectiveSet::fromConfig($policyManager, ['enforce' => [
                'level1_fallback' => false,
                'default-src' => ['self'],
                'block-all-mixed-content' => true,
            ]], 'enforce');
        });

        $this->assertInstanceOf(DirectiveSet::class, $directiveSet);

        $firefox = new Request();
        $firefox->headers->set('User-Agent', 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0');
        $this->assertSame("default-src 'self'", $directiveSet->buildHeaderValue($firefox));
        $this->assertSame("default-src 'self'; block-all-mixed-content", $directiveSet->buildHeaderValue(new Request()));
    }

    /**
     * fenced-frame-src falls back to frame-src, then to child-src, before default-src.
     *
     * @dataProvider provideFencedFrameSrcConfig
     *
     * @param array<string, list<string>> $directives
     */
    public function testFencedFrameSrcFallsBackToFrameSrc(string $expected, array $directives): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => array_merge(['level1_fallback' => true], $directives)], 'enforce');

        $this->assertSame($expected, $directiveSet->buildHeaderValue(new Request()));
    }

    public static function provideFencedFrameSrcConfig(): iterable
    {
        yield 'equal to frame-src: left out' => [
            "default-src 'self'; frame-src frames.example.org",
            ['default-src' => ["'self'"], 'frame-src' => ['frames.example.org'], 'fenced-frame-src' => ['frames.example.org']],
        ];
        yield 'equal to default-src but not to frame-src: kept' => [
            "default-src 'self'; frame-src frames.example.org; fenced-frame-src 'self'",
            ['default-src' => ["'self'"], 'frame-src' => ['frames.example.org'], 'fenced-frame-src' => ["'self'"]],
        ];
        yield 'equal to child-src when frame-src is not set: left out' => [
            "default-src 'self'; child-src frames.example.org",
            ['default-src' => ["'self'"], 'child-src' => ['frames.example.org'], 'fenced-frame-src' => ['frames.example.org']],
        ];
        yield 'equal to default-src when nothing is set in between: left out' => [
            "default-src 'self'",
            ['default-src' => ["'self'"], 'fenced-frame-src' => ["'self'"]],
        ];
    }

    /**
     * @dataProvider provideSourcesToAdd
     *
     * @param array<string, list<string>|true> $directives
     * @param list<string>                     $sources
     */
    public function testAddSources(array $directives, string $name, array $sources, bool $expectedAdded, string $expectedHeader): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => array_merge(['level1_fallback' => true], $directives)], 'enforce');

        $this->assertSame($expectedAdded, $directiveSet->addSources($name, $sources));
        $this->assertSame($expectedHeader, $directiveSet->buildHeaderValue(new Request()));
    }

    public static function provideSourcesToAdd(): iterable
    {
        yield 'appended to the directive' => [
            ['default-src' => ["'self'"], 'frame-src' => ['https://www.youtube.com']],
            'frame-src',
            ['https://player.vimeo.com'],
            true,
            "default-src 'self'; frame-src https://www.youtube.com https://player.vimeo.com",
        ];
        yield 'a source the directive holds is not repeated' => [
            ['default-src' => ["'self'"], 'img-src' => ["'self'", 'img.example.org']],
            'img-src',
            ['img.example.org', 'cdn.example.org', 'cdn.example.org'],
            true,
            "default-src 'self'; img-src 'self' img.example.org cdn.example.org",
        ];
        yield "'none' is replaced" => [
            ['default-src' => ["'self'"], 'object-src' => ["'none'"]],
            'object-src',
            ['https://plugins.example.org'],
            true,
            "default-src 'self'; object-src https://plugins.example.org",
        ];
        yield 'created from default-src' => [
            ['default-src' => ["'self'"]],
            'frame-src',
            ['https://www.youtube.com'],
            true,
            "default-src 'self'; frame-src 'self' https://www.youtube.com",
        ];
        yield 'created from child-src before default-src' => [
            ['default-src' => ["'self'"], 'child-src' => ['frames.example.org']],
            'frame-src',
            ['https://www.youtube.com'],
            true,
            "default-src 'self'; child-src frames.example.org; frame-src frames.example.org https://www.youtube.com",
        ];
        yield 'worker-src created from script-src when child-src is not set' => [
            ['default-src' => ["'self'"], 'script-src' => ["'self'", 'scripts.example.org']],
            'worker-src',
            ['blob:'],
            true,
            "default-src 'self'; script-src 'self' scripts.example.org; worker-src 'self' scripts.example.org blob:",
        ];
        yield 'fenced-frame-src created from frame-src' => [
            ['default-src' => ["'self'"], 'frame-src' => ['frames.example.org']],
            'fenced-frame-src',
            ['ads.example.org'],
            true,
            "default-src 'self'; frame-src frames.example.org; fenced-frame-src frames.example.org ads.example.org",
        ];
        yield "created from a fallback set to 'none', which is left out" => [
            ['default-src' => ["'none'"]],
            'img-src',
            ['img.example.org'],
            true,
            "default-src 'none'; img-src img.example.org",
        ];
        yield 'nothing in the fallback chain: the browser allows any source already' => [
            ['img-src' => ["'self'"]],
            'frame-src',
            ['https://www.youtube.com'],
            false,
            "img-src 'self'",
        ];
        yield 'form-action does not fall back to default-src' => [
            ['default-src' => ["'self'"]],
            'form-action',
            ['https://payments.example.org'],
            false,
            "default-src 'self'",
        ];
        yield 'frame-ancestors does not fall back to default-src' => [
            ['default-src' => ["'self'"]],
            'frame-ancestors',
            ['https://partner.example.org'],
            false,
            "default-src 'self'",
        ];
        yield 'appended to frame-ancestors when it is set' => [
            ['default-src' => ["'self'"], 'frame-ancestors' => ["'self'"]],
            'frame-ancestors',
            ['https://partner.example.org'],
            true,
            "default-src 'self'; frame-ancestors 'self' https://partner.example.org",
        ];
    }

    public function testAddSourcesToADirectiveSentWithoutValue(): void
    {
        $directiveSet = new DirectiveSet();
        $this->collectDeprecations(static function () use ($directiveSet): void {
            $directiveSet->setDirective('default-src', true);
        });

        // Sent without a value, the directive allows nothing: the source is all it allows
        $this->assertTrue($directiveSet->addSources('img-src', ['img.example.org']));
        $this->assertSame('default-src; img-src img.example.org', $directiveSet->buildHeaderValue(new Request()));
    }

    public function testAddSourcesRejectsAnUnknownDirective(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        (new DirectiveSet())->addSources('frames-src', ['https://www.youtube.com']);
    }

    public function testIsEmpty(): void
    {
        $this->assertTrue(DirectiveSet::fromConfig([], 'report')->isEmpty());
        $this->assertTrue(DirectiveSet::fromConfig(['report' => ['level1_fallback' => true]], 'report')->isEmpty());
        $this->assertFalse(DirectiveSet::fromConfig(['report' => ['level1_fallback' => true, 'script-src' => ["'self'"]]], 'report')->isEmpty());
        $this->assertFalse(DirectiveSet::fromConfig(['report' => ['level1_fallback' => true, 'upgrade-insecure-requests' => true]], 'report')->isEmpty());
    }

    /**
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$deprecations, &$previousHandler): bool {
            if (\E_USER_DEPRECATED === $type) {
                $deprecations[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }

    private function createPolicyManager(): PolicyManager
    {
        $policyManager = null;
        $this->collectDeprecations(static function () use (&$policyManager): void {
            $policyManager = new PolicyManager(new UserAgentParser(new UAFamilyParser(Parser::create())));
        });
        \assert($policyManager instanceof PolicyManager);

        return $policyManager;
    }

    private function createDeprecatedPolicyManager(): PolicyManager
    {
        $policyManager = null;
        $this->collectDeprecations(static function () use (&$policyManager): void {
            $policyManager = new PolicyManager();
        });
        \assert($policyManager instanceof PolicyManager);

        return $policyManager;
    }
}
