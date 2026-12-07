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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy\Violation;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\BrowserBugsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\CustomRulesNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsRegexNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\InjectedScriptsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\SchemesNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use UAParser\Parser;

/**
 * @phpstan-import-type ReportData from Report
 */
class FilterTest extends TestCase
{
    /**
     * @dataProvider provideVariousCases
     *
     * @param array<string, string> $payload
     *
     * @phpstan-param ReportData $payload
     */
    public function testScenario(bool $expected, Request $request, array $payload): void
    {
        $filter = new Filter([
            new BrowserBugsNoiseDetector(),
            new DomainsNoiseDetector(),
            new DomainsRegexNoiseDetector(),
            new InjectedScriptsNoiseDetector(),
            new SchemesNoiseDetector(),
            new CustomRulesNoiseDetector([
                '/google\.com/' => ['script-src'],
                'www.gstatic.com' => ['*'],
            ]),
        ]);

        $this->assertSame($expected, $filter->filter($request, new Report($payload)));
    }

    public static function provideVariousCases(): array
    {
        return [
            [true, new Request(), [
                'blocked-uri' => 'https://static.cmptch.com',
                'effective-directive' => 'script-src',
            ]],
            [false, new Request(), [
                'blocked-uri' => 'https://google.com',
                'effective-directive' => 'connect-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://partners.cmptch.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://partners.cmptch.com',
                'effective-directive' => 'object-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://d144fqpiyasmrr.cloudfront.net/uploads/picture/59582.png',
                'effective-directive' => 'img-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://cdncache-a.akamaihd.net',
                'effective-directive' => 'font-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://i_vrtumcjs_info.tlscdn.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://i_vrtumcjs_info.tlscdn.com/path/to/script.js',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://d2x1jgnvxlnz25.cloudfront.net',
                'effective-directive' => 'media-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'http://d2x1jgnvxlnz25.cloudfront.net',
                'effective-directive' => 'media-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'd2x1jgnvxlnz25.cloudfront.net',
                'effective-directive' => 'media-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://nikkomsgchannel',
                'effective-directive' => 'connect-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'nikkomsgchannel',
                'effective-directive' => 'connect-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://query.jollywallet.com',
                'violated-directive' => 'script-src https://domain.com',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://query.jollywallet.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://api.jollywallet.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'source-file' => 'safari-extension://org.adblockplus.adblockplussafari-gryyzr985a',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'source-file' => 'chrome-extension://gighmmpiobklfepjocnamgkkbiglidom',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'inline',
                'source-file' => 'chrome-extension',
                'effective-directive' => 'style-src-elem',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => 'try {  for(var lastpass_iter=0; lastpass',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => '(function () {

        var event_id = docum',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => 'try {
window.AG_onLoad = function(func)',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => 'var BlockAdBlock = function ()',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => 'var FuckAdBlock = function ()',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => "\n ;(function installGlobalHook(window) {",
            ]],
            [true, new Request(), [
                'blocked-uri' => 'ms-appx-web://',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'weixinping',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'ms-browser-extension',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'sraf://img',
                'effective-directive' => 'img-src',
            ]],
            [false, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'style-src',
            ]],
            [false, new Request(), [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
                'script-sample' => "\n ;(function some(window) {",
            ]],
            [true, new Request(), [
                'blocked-uri' => 'https://google.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'www.gstatic.com',
                'effective-directive' => 'script-src',
            ]],
            [true, new Request(), [
                'blocked-uri' => 'inline',
                'source-file' => 'view-source',
                'effective-directive' => 'style-src-attr',
            ]],
        ];
    }

    /**
     * Without a user agent parser, the bugs of Firefox 48 and older are no longer recognized.
     *
     * @dataProvider provideOldFirefoxReports
     *
     * @phpstan-param ReportData $payload
     */
    public function testOldFirefoxReportsAreNotFilteredWithoutAParser(bool $filteredWithAParser, string $userAgent, array $payload): void
    {
        $request = new Request();
        $request->headers->set('user-agent', $userAgent);

        $this->assertFalse((new BrowserBugsNoiseDetector())->match(new Report($payload), $request));
    }

    /**
     * @group legacy
     *
     * @dataProvider provideOldFirefoxReports
     *
     * @phpstan-param ReportData $payload
     */
    public function testOldFirefoxReportsAreFilteredWithADeprecatedParser(bool $filteredWithAParser, string $userAgent, array $payload): void
    {
        $request = new Request();
        $request->headers->set('user-agent', $userAgent);

        $detector = null;
        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Passing a user agent parser to "Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\BrowserBugsNoiseDetector" is deprecated and will not be possible in 4.0: it only serves to recognize the reports of Firefox 48 and older, released in 2016.',
        ], $this->collectDeprecations(static function () use (&$detector): void {
            $detector = new BrowserBugsNoiseDetector(Parser::create());
        }));
        $this->assertInstanceOf(BrowserBugsNoiseDetector::class, $detector);

        $this->assertSame($filteredWithAParser, $detector->match(new Report($payload), $request));
    }

    /**
     * @return array<string, array{bool, string, array<string, string>}>
     */
    public static function provideOldFirefoxReports(): array
    {
        $firefox42 = 'Mozilla/5.0 (X11; Linux x86_64; rv:42.0) Gecko/20100101 Firefox/42.0';

        return [
            'Firefox 42, script-src self' => [true, $firefox42, [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
            ]],
            'Firefox 42, base-uri about' => [true, $firefox42, [
                'blocked-uri' => 'about',
                'effective-directive' => 'base-uri',
            ]],
            'Firefox 42, base-uri about:blank' => [true, $firefox42, [
                'blocked-uri' => 'about:blank',
                'effective-directive' => 'base-uri',
            ]],
            'Iceweasel 38, base-uri about:blank' => [true, 'Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1', [
                'blocked-uri' => 'about:blank',
                'effective-directive' => 'base-uri',
            ]],
            'Firefox Mobile 43, base-uri about:blank' => [true, 'Mozilla/5.0 (Android 4.1.1; Tablet; rv:43.0) Gecko/43.0 Firefox/43.0', [
                'blocked-uri' => 'about:blank',
                'effective-directive' => 'base-uri',
            ]],
            'Firefox 43, script-src self' => [false, 'Mozilla/5.0 (X11; Linux x86_64; rv:42.0) Gecko/20100101 Firefox/43.0', [
                'blocked-uri' => 'self',
                'effective-directive' => 'script-src',
            ]],
            'Firefox 49, base-uri about:blank' => [false, 'Mozilla/5.0 (X11; Linux x86_64; rv:42.0) Gecko/20100101 Firefox/49.0', [
                'blocked-uri' => 'about:blank',
                'effective-directive' => 'base-uri',
            ]],
        ];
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
}
