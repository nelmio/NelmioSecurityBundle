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

use Nelmio\SecurityBundle\Tests\App\Controller\ContentSecurityPolicyAttributeAction;
use Nelmio\SecurityBundle\Tests\App\Controller\HeaderAttributesAction;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Kernel;

final class SecurityCheckCommandTest extends KernelTestCase
{
    public function testTheCommandChecksTheConfigurationOfTheApplication(): void
    {
        $application = new Application(self::bootKernel());
        $tester = new CommandTester($application->find('nelmio:security:check'));
        $tester->execute(['--format' => 'json', '--ignore' => ['csp.routes', 'framing.routes', 'referrer_policy.routes', 'permissions_policy.routes']]);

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

    public function testTheCommandListsTheRoutesThatRelaxAPolicy(): void
    {
        $application = new Application(self::bootKernel());
        $tester = new CommandTester($application->find('nelmio:security:check'));
        $tester->execute(['--ignore' => ['hsts', 'csp.unsafe_inline', 'isolation', 'csp.base_uri']], ['verbosity' => OutputInterface::VERBOSITY_VERBOSE]);
        $display = preg_replace('/\s+/', ' ', $tester->getDisplay()) ?? '';

        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        if (!method_exists(ControllerEvent::class, 'getAttributes')) {
            self::assertSame(Command::SUCCESS, $tester->getStatusCode());
            self::assertStringContainsString(\sprintf('The routes are not reviewed: the attributes of controllers apply from PHP 8.0 and Symfony 6.2 on, and this application runs PHP %s and Symfony %s.', \PHP_VERSION, Kernel::VERSION), $display);
            self::assertStringNotContainsString('.routes', $display);

            return;
        }

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('The controllers of these routes are not read: they are given by a service id rather than by their class, so the attributes they carry are not reviewed. * csp_report: nelmio_security.csp_reporter_controller::indexAction ', $display);

        $tester->execute(['--format' => 'json']);

        /** @var array{findings: list<array{id: string, message: string}>} $output */
        $output = json_decode($tester->getDisplay(), true, 512, \JSON_THROW_ON_ERROR);
        $routes = array_values(array_filter($output['findings'], static function (array $finding): bool {
            return '.routes' === substr($finding['id'], -7);
        }));

        self::assertSame([
            [
                'id' => 'csp.routes',
                'message' => \sprintf('The route "csp_changes_attribute" (%s::__invoke()) relaxes the Content Security Policy: frame-src of the enforced policy now allows https://player.vimeo.com.', ContentSecurityPolicyAttributeAction::class),
            ],
            [
                'id' => 'framing.routes',
                'message' => \sprintf('The route "header_changes_attribute" (%s::__invoke()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.', HeaderAttributesAction::class),
            ],
            [
                'id' => 'permissions_policy.routes',
                'message' => \sprintf('The route "header_changes_attribute" (%s::__invoke()) relaxes the Permissions-Policy: camera=(self) instead of camera=(); microphone=(self "https://meet.example.org") instead of microphone=(self).', HeaderAttributesAction::class),
            ],
        ], array_map(static function (array $finding): array {
            return ['id' => $finding['id'], 'message' => $finding['message']];
        }, $routes));
    }
}
