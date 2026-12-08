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

namespace Nelmio\SecurityBundle\Tests\UserAgent;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\UserAgent\UAFamilyParser\PsrCacheUAFamilyParser;
use Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParser;
use Nelmio\SecurityBundle\UserAgent\UserAgentParser;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use UAParser\Parser;

/**
 * The user agent parsers only serve the browser_adaptive option, deprecated in 3.10 and removed in 4.0.
 *
 * @group legacy
 */
final class UserAgentParserDeprecationTest extends TestCase
{
    public function testUAFamilyParserIsDeprecated(): void
    {
        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParser" class is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.',
        ], $this->collectDeprecations(static function (): void {
            new UAFamilyParser(Parser::create());
        }));
    }

    public function testPsrCacheUAFamilyParserIsDeprecated(): void
    {
        $parser = $this->createStub(\Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParserInterface::class);

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "Nelmio\SecurityBundle\UserAgent\UAFamilyParser\PsrCacheUAFamilyParser" class is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.',
        ], $this->collectDeprecations(static function () use ($parser): void {
            new PsrCacheUAFamilyParser(new ArrayAdapter(), $parser);
        }));
    }

    public function testUserAgentParserIsDeprecated(): void
    {
        $parser = $this->createStub(\Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParserInterface::class);

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "Nelmio\SecurityBundle\UserAgent\UserAgentParser" class is deprecated and will be removed in 4.0, with the "browser_adaptive" option it serves.',
        ], $this->collectDeprecations(static function () use ($parser): void {
            new UserAgentParser($parser);
        }));
    }

    public function testPassingAUserAgentParserToThePolicyManagerIsDeprecated(): void
    {
        $parser = $this->createStub(\Nelmio\SecurityBundle\UserAgent\UserAgentParserInterface::class);

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" class is deprecated and will be removed in 4.0: every browser gets the whole policy, and ignores the directives it does not support.',
        ], $this->collectDeprecations(static function () use ($parser): void {
            new PolicyManager($parser);
        }));
    }

    public function testThePolicyManagerWithoutParserIsDeprecatedAsWell(): void
    {
        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: The "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" class is deprecated and will be removed in 4.0: every browser gets the whole policy, and ignores the directives it does not support.',
        ], $this->collectDeprecations(static function (): void {
            new PolicyManager();
        }));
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
