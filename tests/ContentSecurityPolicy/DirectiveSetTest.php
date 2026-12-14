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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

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
     * @param array<string, list<string>|true> $directives
     */
    #[DataProvider('provideVariousConfig')]
    public function testFromConfig(string $expected, string $ua, array $directives): void
    {
        $ds = DirectiveSet::fromConfig(['enforce' => array_merge(['level1_fallback' => true], $directives)], 'enforce');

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
                'manifest-src media.example.org \'self\'; '.
                'media-src media.example.org \'self\'; '.
                'object-src object.example.org \'self\'; '.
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
                ],
            ],

            [
                'default-src \'none\'; '.
                'base-uri \'none\'; '.
                'form-action \'none\'',
                self::UA_CHROME,
                [
                    'default-src' => ['none'],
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
     * Safari gets the CSP Level 2 and 3 directives, as Chrome and Firefox do.
     *
     * @see https://github.com/nelmio/NelmioSecurityBundle/issues/395
     */
    #[DataProvider('provideModernBrowsers')]
    public function testModernBrowsersGetTheLevel2And3Directives(string $userAgent): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => [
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
     * @param array<string, list<string>> $signatures
     *
     * @phpstan-param array<string, array{
     *     enforce?: array<string, mixed>,
     *     report?: array<string, mixed>,
     * }> $config
     */
    #[DataProvider('provideConfigAndSignatures')]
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
     * Firefox gets child-src, and the directives it does not support, which it ignores.
     *
     * @param array<string, list<string>|true> $directives
     */
    #[DataProvider('provideChildSrcConfig')]
    public function testFirefoxGetsChildSrc(string $expected, string $userAgent, array $directives): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => ['level1_fallback' => false] + $directives], 'enforce');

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
            'Firefox, unsupported directives are sent too' => ["default-src 'self'; require-trusted-types-for 'script'; fenced-frame-src 'none'", self::UA_FIREFOX_RECENT, [
                'default-src' => ["'self'"],
                'require-trusted-types-for' => ['script'],
                'fenced-frame-src' => ["'none'"],
            ]],
        ];
    }

    public function testSandboxCannotBeSetWithoutValueOnOtherDirectives(): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('The CSP directive "script-src" requires a value.');

        $directiveSet->setDirective('script-src', true);
    }

    /**
     * A ";" starts another directive and a "," another policy: a value holding one says more than its directive.
     */
    #[DataProvider('provideValuesWithASeparator')]
    public function testValueWithASeparatorIsRejected(string $name, string $value): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf('The value of the CSP directive "%s" must not hold a ";", a "," or a line break: ";" starts another directive and "," another policy.', $name));

        $directiveSet->setDirective($name, $value);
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

    public function testSetDirectivesRejectsAValueWithASeparator(): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('The value of the CSP directive "img-src" must not hold a ";", a "," or a line break');

        $directiveSet->setDirectives(['default-src' => "'self'", 'img-src' => '*; script-src *']);
    }

    public function testFromConfigRejectsAValueWithASeparator(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('The value of the CSP directive "default-src" must not hold a ";", a "," or a line break');

        DirectiveSet::fromConfig(['enforce' => [
            'level1_fallback' => false,
            'default-src' => ["'self'; script-src *"],
        ]], 'enforce');
    }

    /**
     * @param string|true $value
     */
    #[DataProvider('provideValuesWithoutSeparator')]
    public function testValueWithoutSeparatorIsAccepted(string $name, $value, string $expectedHeader): void
    {
        $directiveSet = new DirectiveSet();
        $directiveSet->setDirective($name, $value);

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
        $this->expectExceptionMessageIsOrContains('Unknown CSP directive name: navigate-to');

        $directiveSet->setDirective('navigate-to', "'self'");
    }

    /**
     * These directives left the Content Security Policy specification: deprecated in 3.10, removed in 4.0.
     *
     * @param string|true $value
     */
    #[DataProvider('provideRemovedDirectives')]
    public function testRemovedDirectivesAreRejected(string $name, $value): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('Unknown CSP directive name: '.$name);

        $directiveSet->setDirective($name, $value);
    }

    /**
     * @return array<string, array{string, string|true}>
     */
    public static function provideRemovedDirectives(): array
    {
        return [
            'plugin-types' => ['plugin-types', 'application/pdf'],
            'prefetch-src' => ['prefetch-src', "'self'"],
            'block-all-mixed-content' => ['block-all-mixed-content', true],
        ];
    }

    /**
     * 3.10 reports these calls too: 4.0 refuses the name whatever the call.
     */
    #[DataProvider('provideCallsClearingOrReadingARemovedDirective')]
    public function testClearingOrReadingARemovedDirectiveIsRejected(string $name, string $call): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('Unknown CSP directive name: '.$name);

        if ('get' === $call) {
            $directiveSet->getDirective($name);
        } elseif ('set false' === $call) {
            // @phpstan-ignore argument.type
            $directiveSet->setDirective($name, false);
        } else {
            $directiveSet->setDirective($name, '');
        }
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideCallsClearingOrReadingARemovedDirective(): iterable
    {
        foreach (['plugin-types', 'prefetch-src', 'block-all-mixed-content'] as $name) {
            yield $name.' cleared' => [$name, 'set empty'];
            yield $name.' read' => [$name, 'get'];
        }

        yield 'block-all-mixed-content set to false' => ['block-all-mixed-content', 'set false'];
    }

    public function testRemovedDirectivesAreNotListed(): void
    {
        $names = DirectiveSet::getNames();

        $this->assertArrayNotHasKey('plugin-types', $names);
        $this->assertArrayNotHasKey('prefetch-src', $names);
        $this->assertArrayNotHasKey('block-all-mixed-content', $names);
    }

    public function testReadingAnUnknownDirectiveIsRejected(): void
    {
        $directiveSet = new DirectiveSet();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('Unknown CSP directive name: scripts-src');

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

    public function testFromConfigKeepsEveryDirective(): void
    {
        $directiveSet = DirectiveSet::fromConfig(['enforce' => [
            'level1_fallback' => false,
            'default-src' => ['self'],
            'script-src-elem' => ['self'],
            'fenced-frame-src' => ['https://ads.example.org'],
            'webrtc' => ['block'],
            'upgrade-insecure-requests' => true,
        ]], 'enforce');

        $this->assertSame(
            "default-src 'self'; upgrade-insecure-requests; fenced-frame-src https://ads.example.org; webrtc 'block'",
            $directiveSet->buildHeaderValue(new Request())
        );
    }

    /**
     * fenced-frame-src falls back to frame-src, then to child-src, before default-src.
     *
     * @param array<string, list<string>> $directives
     */
    #[DataProvider('provideFencedFrameSrcConfig')]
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
     * @param array<string, list<string>|true> $directives
     * @param list<string>                     $sources
     */
    #[DataProvider('provideSourcesToAdd')]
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
}
