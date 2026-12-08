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
}
