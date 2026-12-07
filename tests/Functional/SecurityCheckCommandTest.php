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

use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class SecurityCheckCommandTest extends KernelTestCase
{
    public function testTheCommandChecksTheConfigurationOfTheApplication(): void
    {
        $application = new Application(self::bootKernel());
        $tester = new CommandTester($application->find('nelmio:security:check'));
        $tester->execute(['--format' => 'json']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());

        /** @var array{findings: list<array{id: string, message: string}>} $output */
        $output = json_decode($tester->getDisplay(), true, 512, \JSON_THROW_ON_ERROR);

        self::assertSame([
            'hsts.missing',
            'csp.unsafe_inline',
            'isolation.report_to',
            'csp.base_uri',
        ], array_column($output['findings'], 'id'));
        self::assertSame('The path "^/test-report-only" sends its policies in Report-Only mode without report_to: browsers have nowhere to send the reports.', $output['findings'][2]['message']);
    }
}
