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
    private const CONFIG = [
        'enforce' => ['level1_fallback' => false, 'default-src' => ['self'], 'script-src' => ['self']],
        'report' => ['level1_fallback' => true, 'default-src' => ['none']],
    ];

    public function testItBuildsThePolicyOfItsKind(): void
    {
        $enforce = ConfigurationDirectiveSetBuilder::create(new PolicyManager(), self::CONFIG, 'enforce');
        $report = ConfigurationDirectiveSetBuilder::create(new PolicyManager(), self::CONFIG, 'report');

        $this->assertSame("default-src 'self'", $enforce->buildDirectiveSet()->buildHeaderValue(new Request()));
        $this->assertSame("default-src 'none'", $report->buildDirectiveSet()->buildHeaderValue(new Request()));
    }

    public function testChangingAPolicyDoesNotChangeTheNextOne(): void
    {
        $builder = new ConfigurationDirectiveSetBuilder(new PolicyManager(), self::CONFIG, 'enforce');

        $first = $builder->buildDirectiveSet();
        $first->setDirective('script-src', "'self' 'unsafe-eval'");
        $first->setDirective('default-src', '');
        $first->setLevel1Fallback(true);

        $this->assertSame("script-src 'self' 'unsafe-eval'", $first->buildHeaderValue(new Request()));

        $second = $builder->buildDirectiveSet();

        $this->assertNotSame($first, $second);
        $this->assertSame("default-src 'self'", $second->buildHeaderValue(new Request()));
        $this->assertSame(
            "default-src 'self'; script-src 'self' 'sha256-abc'",
            $second->buildHeaderValue(new Request(), ['script-src' => ['sha256-abc']]),
            'the fallback of the configuration is kept'
        );
    }

    public function testEveryPolicyHoldsTheConfiguration(): void
    {
        $builder = new ConfigurationDirectiveSetBuilder(new PolicyManager(), self::CONFIG, 'enforce');

        $first = $builder->buildDirectiveSet();
        $second = $builder->buildDirectiveSet();

        $this->assertSame($first->buildHeaderValue(new Request()), $second->buildHeaderValue(new Request()));
        $this->assertSame("'self'", $first->getDirective('default-src'));
        $this->assertSame("'self'", $second->getDirective('script-src'));
    }
}
