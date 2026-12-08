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

namespace Nelmio\SecurityBundle\Tests\ExternalRedirect;

use Nelmio\SecurityBundle\ExternalRedirect\AllowListBasedTargetValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AllowListBasedTargetValidatorTest extends TestCase
{
    #[DataProvider('provideTargets')]
    public function testTheDotsOfAnAllowedHostOnlyMatchADot(string $target, bool $allowed): void
    {
        $validator = new AllowListBasedTargetValidator(['example.co.uk']);

        $this->assertSame($allowed, $validator->isTargetAllowed($target));
    }

    public static function provideTargets(): iterable
    {
        yield 'the host' => ['https://example.co.uk/', true];
        yield 'a subdomain' => ['https://www.example.co.uk/', true];
        yield 'another character instead of a dot' => ['https://examplexco.uk/', false];
        yield 'a subdomain of a look-alike host' => ['https://www.example-co.uk/', false];
    }

    public function testATargetWithoutHostIsRejected(): void
    {
        $validator = new AllowListBasedTargetValidator(['example.org']);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('Url "/path" does not contain a host name.');

        $validator->isTargetAllowed('/path');
    }

    public function testAnEmptyAllowListAllowsNothing(): void
    {
        $validator = new AllowListBasedTargetValidator([]);

        $this->assertFalse($validator->isTargetAllowed('https://example.org/'));
    }

    #[DataProvider('provideTargetsOfHostsWithOptions')]
    public function testAnAllowedHostCanLeaveOutItsSubdomains(string $target, bool $allowed): void
    {
        $validator = new AllowListBasedTargetValidator([
            'example.org',
            ['host' => 'example.com', 'subdomains' => false],
            ['example.net' => ['subdomains' => false]],
            ['host' => 'example.edu'],
        ]);

        $this->assertSame($allowed, $validator->isTargetAllowed($target));
    }

    public static function provideTargetsOfHostsWithOptions(): iterable
    {
        yield 'a host name' => ['https://example.org/', true];
        yield 'a subdomain of a host name' => ['https://www.example.org/', true];
        yield 'a host allowed without its subdomains' => ['https://example.com/', true];
        yield 'a subdomain of a host allowed without its subdomains' => ['https://www.example.com/', false];
        yield 'a host allowed without its subdomains in the short form' => ['https://example.net/', true];
        yield 'a subdomain of a host allowed without its subdomains in the short form' => ['https://www.example.net/', false];
        yield 'a subdomain of a host without options' => ['https://www.example.edu/', true];
        yield 'a host not listed' => ['https://example.info/', false];
    }

    /**
     * @param array<string, mixed> $allowedHost
     */
    #[DataProvider('provideInvalidAllowedHosts')]
    public function testAnInvalidAllowedHostIsRejected(array $allowedHost, string $expectedMessage): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($expectedMessage);

        new AllowListBasedTargetValidator([$allowedHost]);
    }

    public static function provideInvalidAllowedHosts(): iterable
    {
        yield 'a misspelt option' => [
            ['host' => 'example.com', 'subdomain' => false],
            'Unrecognized option "subdomain" for an allowed host, write it "example.org" or ["host" => "example.org", "subdomains" => false].',
        ];
        yield 'subdomains that is not a boolean' => [
            ['host' => 'example.com', 'subdomains' => 'no'],
            'The "subdomains" option of the allowed host "example.com" must be a boolean, got string.',
        ];
        yield 'options without a host name' => [
            ['subdomains' => false],
            'An allowed host needs a host name, write it "example.org" or ["host" => "example.org", "subdomains" => false].',
        ];
    }
}
