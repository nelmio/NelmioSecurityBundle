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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy\Violation\Filter;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsRegexNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

class DomainsRegexNoiseDetectorTest extends TestCase
{
    #[DataProvider('provideNoise')]
    public function testNoiseIsDetected(string $blockedUri): void
    {
        $this->assertTrue((new DomainsRegexNoiseDetector())->match(new Report(['blocked-uri' => $blockedUri]), new Request()));
    }

    public static function provideNoise(): iterable
    {
        yield 'pinterest' => ['https://assets.pinterest.com'];
        yield 'pinterest with a path' => ['https://assets.pinterest.com/js/pinit.js'];
        yield 'pinterest over http' => ['http://assets.pinterest.com/js/pinit.js'];
        yield 'prestadb' => ['https://a.prestadb.net'];
        yield 'akamaihd' => ['https://cdncache-a.akamaihd.net'];
        yield 'akamaihd with a port' => ['https://cdncache-a.akamaihd.net:8443/x'];
        yield 'cmptch' => ['https://static.cmptch.com'];
        yield 'dnsqa.me' => ['https://a.dnsqa.me'];
        yield 'grammarly' => ['https://a.grammarly.io'];
        yield 'hwcdn' => ['https://a.b.hwcdn.net'];
        yield 'tlscdn' => ['https://i_vrtumcjs_info.tlscdn.com/path/to/script.js'];
        yield 'visadd' => ['https://a.visadd.com'];
        yield 'youdao' => ['https://shared.youdao.com/x.js'];
        yield 'capgemini wildcard' => ['https://*.capgemini.com'];
        yield 'dnsqa2016' => ['https://a.dnsqa2016.com'];
        yield 'jollywallet' => ['https://query.jollywallet.com'];
        yield 'dnsqa365' => ['https://a.dnsqa365.com'];
        yield 'dnsqa with another suffix' => ['https://a.dnsqa.net/x'];
        yield 'tumblr media' => ['https://12.media.tumblr.com/x.png'];
        yield 'alldebrid' => ['https://www.alldebrid.fr'];
        yield 'gwdang' => ['https://browser.gwdang.com'];
    }

    #[DataProvider('provideRealViolations')]
    public function testAReportForAnotherHostIsKept(string $blockedUri): void
    {
        $this->assertFalse((new DomainsRegexNoiseDetector())->match(new Report(['blocked-uri' => $blockedUri]), new Request()));
    }

    public static function provideRealViolations(): iterable
    {
        yield 'noise domain in the path' => ['https://evil.example/x.pinterest.com'];
        yield 'noise domain in the query string' => ['https://evil.example/?u=https://a.akamaihd.net'];
        yield 'noise domain in the fragment' => ['https://evil.example/#.blogspot.com'];
        yield 'noise domain as user info' => ['https://a.pinterest.com@evil.example/'];
        yield 'noise domain as a prefix of the host' => ['https://a.blogspot.com.evil.example'];
        yield 'bit.ly as a prefix of the host' => ['https://bit.lyevil.example'];
        yield 'alldebrid as a prefix of the host' => ['https://www.alldebrid.fr.evil.example'];
        yield 'gwdang as a prefix of the host' => ['https://browser.gwdang.com.evil.example'];
        yield 'tumblr media as a prefix of the host' => ['https://12.media.tumblr.com.evil.example'];
        yield 'youdao as a suffix of another name' => ['https://evilyoudao.com'];
        yield 'jollywallet as a suffix of another name' => ['https://eviljollywallet.com'];
        yield 'dnsqa2016 with other characters for the dots' => ['https://adnsqa2016xcom.example'];
        yield 'dnsqa as a label of another domain' => ['https://a.dnsqa.evil.example'];
        yield 'dnsqa365 as a label of another domain' => ['https://a.dnsqa365.evil.example'];
        // anyone can publish on these hosts, or have them redirect to a script
        yield 'blogspot' => ['https://someone.blogspot.com/'];
        yield 'bit.ly' => ['https://bit.ly/abc'];
        yield 'another host' => ['https://example.org/script.js'];
        yield 'keyword' => ['self'];
        yield 'another scheme' => ['ftp://assets.pinterest.com'];
    }

    public function testAReportWithoutBlockedUriIsKept(): void
    {
        $this->assertFalse((new DomainsRegexNoiseDetector())->match(new Report([]), new Request()));
    }
}
