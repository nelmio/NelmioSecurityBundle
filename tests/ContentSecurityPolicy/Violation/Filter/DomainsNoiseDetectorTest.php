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

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

class DomainsNoiseDetectorTest extends TestCase
{
    /**
     * Anyone can publish a script on these hosts: a report naming one of them may be the trace of an
     * injection, and is not dropped as noise.
     */
    #[DataProvider('provideHostsOpenToAnyone')]
    public function testAReportForAHostOpenToAnyoneIsKept(string $blockedUri): void
    {
        $this->assertFalse((new DomainsNoiseDetector())->match(new Report(['blocked-uri' => $blockedUri]), new Request()));
    }

    public static function provideHostsOpenToAnyone(): iterable
    {
        yield 'S3 bucket' => ['https://s3.amazonaws.com/some-bucket/payload.js'];
        yield 'S3 bucket, us-west-1' => ['https://s3-us-west-1.amazonaws.com/some-bucket/payload.js'];
        yield 'S3 bucket, eu-central-1' => ['https://s3.eu-central-1.amazonaws.com/some-bucket/payload.js'];
        yield 'Google Cloud Storage bucket' => ['https://commondatastorage.googleapis.com/some-bucket/payload.js'];
        yield 'Google Drive' => ['https://googledrive.com/host/some-folder/payload.js'];
        yield 'GitHub repository' => ['https://github.com/someone/repository/raw/main/payload.js'];
        yield 'RawGit' => ['https://rawgit.com/someone/repository/main/payload.js'];
        yield 'Google Tag Manager container' => ['https://www.googletagmanager.com/gtm.js?id=GTM-XXXX'];
    }

    #[DataProvider('provideNoise')]
    public function testNoiseIsDetected(string $blockedUri): void
    {
        $this->assertTrue((new DomainsNoiseDetector())->match(new Report(['blocked-uri' => $blockedUri]), new Request()));
    }

    public static function provideNoise(): iterable
    {
        yield 'translation extension' => ['https://translate.google.com/translate_a/element.js'];
        yield 'translation API' => ['https://translate.googleapis.com/x'];
        yield 'named bucket' => ['https://teamgum.s3.amazonaws.com/x.js'];
        yield 'image proxy' => ['https://camo.githubusercontent.com/x.png'];
        yield 'named GitHub page' => ['https://reek.github.io/x.js'];
        yield 'proxy' => ['https://gateway.zscaler.net/x'];
        yield 'host without scheme' => ['about'];
    }

    public function testAReportWithoutBlockedUriIsKept(): void
    {
        $this->assertFalse((new DomainsNoiseDetector())->match(new Report([]), new Request()));
    }
}
