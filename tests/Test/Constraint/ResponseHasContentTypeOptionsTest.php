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

namespace Nelmio\SecurityBundle\Tests\Test\Constraint;

use Nelmio\SecurityBundle\Test\Constraint\ResponseHasContentTypeOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Response;

final class ResponseHasContentTypeOptionsTest extends TestCase
{
    use FailureMessageTrait;

    public function testMatchesWithCorrectHeader(): void
    {
        $response = new Response();
        $response->headers->set('X-Content-Type-Options', 'nosniff');

        $constraint = new ResponseHasContentTypeOptions();

        $this->assertTrue($constraint->evaluate($response, '', true));
    }

    public function testDoesNotMatchWithDifferentValue(): void
    {
        $response = new Response();
        $response->headers->set('X-Content-Type-Options', 'other');

        $constraint = new ResponseHasContentTypeOptions();

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testDoesNotMatchWithMissingHeader(): void
    {
        $response = new Response();

        $constraint = new ResponseHasContentTypeOptions();

        $this->assertFalse($constraint->evaluate($response, '', true));
    }

    public function testToString(): void
    {
        $constraint = new ResponseHasContentTypeOptions();

        $this->assertSame('has X-Content-Type-Options header set to "nosniff"', $constraint->toString());
    }

    /**
     * @param mixed $other
     */
    #[DataProvider('provideFailureMessages')]
    public function testFailureMessage($other, string $expected): void
    {
        $this->assertSame($expected, self::failureMessage(new ResponseHasContentTypeOptions(), $other));
    }

    public static function provideFailureMessages(): iterable
    {
        $failure = "Failed asserting that the Response has X-Content-Type-Options header set to \"nosniff\".\n";

        yield 'not a response' => ['sniff', $failure.'Value is not a Response object'];
        yield 'header missing' => [new Response(), $failure.'X-Content-Type-Options header is missing'];
        yield 'other value' => [
            self::responseWithHeader('X-Content-Type-Options', 'sniff'),
            $failure.'X-Content-Type-Options header is "sniff" instead of "nosniff"',
        ];
    }
}
