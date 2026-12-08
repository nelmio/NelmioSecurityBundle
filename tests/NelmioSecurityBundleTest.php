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

namespace Nelmio\SecurityBundle\Tests;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Nelmio\SecurityBundle\NelmioSecurityBundle;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\Request;

final class NelmioSecurityBundleTest extends TestCase
{
    public function testTheReportFilterUsesTheNoiseDetectorsTaggedByTheApplication(): void
    {
        $container = new ContainerBuilder();
        (new NelmioSecurityBundle())->build($container);
        $container->register('nelmio_security.csp_report.filter', Filter::class)->setPublic(true);
        $container->register('app.noise_detector', DomainsNoiseDetector::class)->addTag('nelmio_security.csp_report_filter');
        $container->compile();

        $filter = $container->get('nelmio_security.csp_report.filter');

        self::assertInstanceOf(Filter::class, $filter);
        self::assertTrue($filter->filter(new Request(), new Report(['blocked-uri' => 'https://translate.google.com/a.js'])));
        self::assertFalse($filter->filter(new Request(), new Report(['blocked-uri' => 'https://evil.example.com/a.js'])));
    }
}
