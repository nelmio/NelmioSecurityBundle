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

namespace Nelmio\SecurityBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ExternalRedirectionTest extends WebTestCase
{
    public function testHasHeaders(): void
    {
        $client = static::createClient();

        $client->request('GET', '/external_redirect');

        $this->assertResponseStatusCodeSame(302);
        $this->assertResponseHeaderSame('location', '/');
    }

    #[DataProvider('provideRedirectHosts')]
    public function testAnAllowedHostCanLeaveOutItsSubdomains(string $host, string $location): void
    {
        $client = static::createClient();

        $client->request('GET', '/external_redirect/'.$host);

        $this->assertResponseStatusCodeSame(302);
        $this->assertResponseHeaderSame('location', $location);
    }

    public static function provideRedirectHosts(): iterable
    {
        yield 'a host allowed without its subdomains' => ['example.org', 'https://example.org/'];
        yield 'a subdomain of a host allowed without its subdomains' => ['www.example.org', '/'];
        yield 'a host allowed with its subdomains' => ['example.net', 'https://example.net/'];
        yield 'a subdomain of a host allowed with its subdomains' => ['www.example.net', 'https://www.example.net/'];
    }

    #[DataProvider('provideResponseRedirectHosts')]
    public function testAHostAllowedByTheResponseCanLeaveOutItsSubdomains(string $host, string $location): void
    {
        $client = static::createClient();

        $client->request('GET', '/external_redirect_response/'.$host);

        $this->assertResponseStatusCodeSame(302);
        $this->assertResponseHeaderSame('location', $location);
    }

    public static function provideResponseRedirectHosts(): iterable
    {
        yield 'a host allowed without its subdomains' => ['example.com', 'https://example.com/'];
        yield 'a subdomain of a host allowed without its subdomains' => ['www.example.com', '/'];
        yield 'a subdomain of a host allowed with its subdomains' => ['www.example.edu', 'https://www.example.edu/'];
    }
}
