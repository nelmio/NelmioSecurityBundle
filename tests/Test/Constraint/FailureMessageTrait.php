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

use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\Constraint\Constraint;
use PHPUnit\Framework\ExpectationFailedException;
use Symfony\Component\HttpFoundation\Response;

trait FailureMessageTrait
{
    /**
     * Returns the message a user of the constraint reads when it does not match.
     *
     * @param mixed $other
     */
    private static function failureMessage(Constraint $constraint, $other): string
    {
        try {
            $constraint->evaluate($other);
        } catch (ExpectationFailedException $e) {
            return $e->getMessage();
        }

        throw new AssertionFailedError('The constraint matches the value.');
    }

    private static function responseWithHeader(string $name, ?string $value): Response
    {
        $response = new Response();
        $response->headers->set($name, $value);

        return $response;
    }
}
