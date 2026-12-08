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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy;

use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class ConfigurationDirectiveSetBuilderTest extends TestCase
{
    private const CONFIG = ['enforce' => [
        'level1_fallback' => false,
        'default-src' => ['self'],
        'webrtc' => ['block'],
    ]];

    public function testCreateNeedsNoPolicyManager(): void
    {
        $builder = null;

        $this->assertSame([], $this->collectDeprecations(static function () use (&$builder): void {
            $builder = ConfigurationDirectiveSetBuilder::create(self::CONFIG, 'enforce');
        }));

        $this->assertInstanceOf(ConfigurationDirectiveSetBuilder::class, $builder);
        $this->assertSame("default-src 'self'; webrtc 'block'", $builder->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    public function testTheConstructorNeedsNoPolicyManager(): void
    {
        $builder = null;

        $this->assertSame([], $this->collectDeprecations(static function () use (&$builder): void {
            $builder = new ConfigurationDirectiveSetBuilder(self::CONFIG, 'enforce');
        }));

        $this->assertInstanceOf(ConfigurationDirectiveSetBuilder::class, $builder);
        $this->assertSame("default-src 'self'; webrtc 'block'", $builder->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    /**
     * @group legacy
     */
    public function testPassingAPolicyManagerToCreateIsDeprecated(): void
    {
        $policyManager = $this->createDeprecatedPolicyManager();
        $builder = null;

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Passing a "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" to "Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder::create()" is deprecated and will not be possible in 4.0: leave it out, every browser gets the whole policy.',
        ], $this->collectDeprecations(static function () use ($policyManager, &$builder): void {
            $builder = ConfigurationDirectiveSetBuilder::create($policyManager, self::CONFIG, 'enforce');
        }));

        $this->assertInstanceOf(ConfigurationDirectiveSetBuilder::class, $builder);
        $this->assertSame("default-src 'self'; webrtc 'block'", $builder->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    /**
     * @group legacy
     */
    public function testPassingAPolicyManagerToTheConstructorIsDeprecated(): void
    {
        $policyManager = $this->createDeprecatedPolicyManager();
        $builder = null;

        $this->assertSame([
            'Since nelmio/security-bundle 3.10.0: Passing a "Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager" to "Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder::__construct()" is deprecated and will not be possible in 4.0: leave it out, every browser gets the whole policy.',
        ], $this->collectDeprecations(static function () use ($policyManager, &$builder): void {
            $builder = new ConfigurationDirectiveSetBuilder($policyManager, self::CONFIG, 'enforce');
        }));

        $this->assertInstanceOf(ConfigurationDirectiveSetBuilder::class, $builder);
        $this->assertSame("default-src 'self'; webrtc 'block'", $builder->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    /**
     * The bundle builds the policy of browser_adaptive this way: the option reports its deprecation.
     *
     * @group legacy
     */
    public function testCreateWithPolicyManagerTriggersNoDeprecation(): void
    {
        $policyManager = $this->createDeprecatedPolicyManager();
        $builder = null;

        $this->assertSame([], $this->collectDeprecations(static function () use ($policyManager, &$builder): void {
            $builder = ConfigurationDirectiveSetBuilder::createWithPolicyManager($policyManager, self::CONFIG, 'enforce');
        }));

        $this->assertInstanceOf(ConfigurationDirectiveSetBuilder::class, $builder);
        $this->assertSame("default-src 'self'; webrtc 'block'", $builder->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    private function createDeprecatedPolicyManager(): PolicyManager
    {
        $policyManager = null;
        $this->collectDeprecations(static function () use (&$policyManager): void {
            $policyManager = new PolicyManager();
        });
        \assert($policyManager instanceof PolicyManager);

        return $policyManager;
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
