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

namespace Nelmio\SecurityBundle\Test\Constraint;

use PHPUnit\Framework\Constraint\Constraint;
use Symfony\Component\HttpFoundation\Response;

final class ResponseHasStrictTransportSecurity extends Constraint
{
    /**
     * @var int
     */
    private $maxAge;

    /**
     * @var bool
     */
    private $includeSubDomains;

    /**
     * @var bool
     */
    private $preload;

    public function __construct(int $maxAge = 31536000, bool $includeSubDomains = true, bool $preload = true)
    {
        $this->maxAge = $maxAge;
        $this->includeSubDomains = $includeSubDomains;
        $this->preload = $preload;
    }

    public function toString(): string
    {
        return 'has Strict-Transport-Security header properly configured';
    }

    /**
     * @param mixed $other
     */
    protected function matches($other): bool
    {
        if (!$other instanceof Response) {
            return false;
        }

        if (!$other->headers->has('Strict-Transport-Security')) {
            return false;
        }

        $headerValue = $other->headers->get('Strict-Transport-Security');

        if (null === $headerValue) {
            return false;
        }

        return [] === $this->findIssues($headerValue);
    }

    /**
     * @param mixed $other
     */
    protected function failureDescription($other): string
    {
        return 'the Response '.$this->toString();
    }

    /**
     * @param mixed $other
     */
    protected function additionalFailureDescription($other): string
    {
        if (!$other instanceof Response) {
            return 'Value is not a Response object';
        }

        if (!$other->headers->has('Strict-Transport-Security')) {
            return 'Strict-Transport-Security header is missing';
        }

        $headerValue = $other->headers->get('Strict-Transport-Security');

        if (null === $headerValue) {
            return 'Strict-Transport-Security header is empty';
        }

        $issues = $this->findIssues($headerValue);

        return \sprintf(
            'Strict-Transport-Security header is "%s" but %s',
            $headerValue,
            implode(', ', $issues)
        );
    }

    /**
     * @return list<string>
     */
    private function findIssues(string $headerValue): array
    {
        $directives = self::parse($headerValue);
        $issues = [];

        // The whole value is compared: 3153600 is not found in "max-age=31536000"
        $maxAge = $directives['max-age'] ?? '';
        if (!ctype_digit($maxAge) || (int) $maxAge !== $this->maxAge) {
            $issues[] = \sprintf('max-age should be %d', $this->maxAge);
        }

        if ($this->includeSubDomains && !isset($directives['includesubdomains'])) {
            $issues[] = 'should include includeSubDomains';
        }

        if ($this->preload && !isset($directives['preload'])) {
            $issues[] = 'should include preload';
        }

        return $issues;
    }

    /**
     * @return array<string, string> The value of each directive, by lowercase directive name
     */
    private static function parse(string $headerValue): array
    {
        $directives = [];

        foreach (explode(';', $headerValue) as $directive) {
            $parts = explode('=', $directive, 2);
            $name = strtolower(trim($parts[0]));
            if ('' === $name) {
                continue;
            }

            $value = trim($parts[1] ?? '');
            if (\strlen($value) >= 2 && str_starts_with($value, '"') && str_ends_with($value, '"')) {
                $value = substr($value, 1, -1);
            }

            // RFC 6797 allows a directive once: the first one is read
            if (!isset($directives[$name])) {
                $directives[$name] = $value;
            }
        }

        return $directives;
    }
}
