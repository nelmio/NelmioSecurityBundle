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

namespace Nelmio\SecurityBundle\Tests\Command;

use Nelmio\SecurityBundle\Command\SecurityCheckCommand;
use Nelmio\SecurityBundle\DependencyInjection\Configuration;
use Nelmio\SecurityBundle\SecurityCheck\RouteChecker;
use Nelmio\SecurityBundle\Tests\SecurityCheck\Fixtures\RelaxingController;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ParameterBag\ContainerBag;
use Symfony\Component\DependencyInjection\ParameterBag\FrozenParameterBag;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Routing\RouterInterface;

final class SecurityCheckCommandTest extends TestCase
{
    /**
     * Only external_redirects.missing, an info finding, is left.
     */
    private const INFO_ONLY = [
        'forced_ssl' => ['enabled' => true, 'hsts_max_age' => 31536000, 'hsts_subdomains' => true],
        'content_type' => ['nosniff' => true],
        'clickjacking' => ['paths' => ['^/.*' => 'DENY']],
        'referrer_policy' => ['enabled' => true, 'policies' => ['strict-origin-when-cross-origin']],
        'permissions_policy' => ['enabled' => true, 'policies' => ['camera' => []]],
        'csp' => ['enforce' => ['default-src' => ['none'], 'base-uri' => ['none']]],
        'cross_origin_isolation' => ['enabled' => true, 'paths' => ['^/.*' => ['corp' => 'same-site']]],
    ];

    public function testFindingsFailTheCommand(): void
    {
        $tester = $this->execute([]);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        $display = $tester->getDisplay();
        self::assertStringContainsString(' WARNING  hsts.missing', $display);
        self::assertStringContainsString('No Strict-Transport-Security header is sent: forced_ssl is not enabled.', $display);
        self::assertStringContainsString('→ Enable forced_ssl with hsts_max_age: 31536000', $display);
        self::assertStringContainsString(' INFO  external_redirects.missing', $display);
        self::assertStringContainsString('Errors: 0, warnings: 7, info: 1.', $display);
    }

    public function testInfoFindingsDoNotFailTheCommand(): void
    {
        $tester = $this->execute(self::INFO_ONLY);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString(' INFO  external_redirects.missing', $tester->getDisplay());
        self::assertStringContainsString('Errors: 0, warnings: 0, info: 1.', $tester->getDisplay());
    }

    public function testNoFinding(): void
    {
        $tester = $this->execute(self::INFO_ONLY + ['external_redirects' => ['abort' => true]]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('[OK] No finding.', $tester->getDisplay());
        self::assertStringNotContainsString('Errors:', $tester->getDisplay());
    }

    public function testTheTextReportListsTheFindingsUnderTheTitle(): void
    {
        $tester = $this->execute(self::withAnIncompleteIsolation(self::INFO_ONLY));

        // The summary that follows is padded to the width of the terminal
        $expected = <<<'TXT'

NelmioSecurityBundle security headers check
===========================================

 Only the headers this bundle sends, and the session cookie, are checked.
 Skip with --ignore the checks of the headers set by the web server, a proxy or a CDN.

  INFO  isolation.incomplete
   The path "^/embed" sends Cross-Origin-Embedder-Policy without Cross-Origin-Opener-Policy: same-origin, so its pages are not cross-origin isolated.
   → Add coop: same-origin to this path if its pages need cross-origin isolation (SharedArrayBuffer, precise timers), otherwise COEP is not needed.

  INFO  external_redirects.missing
   Redirects to other sites are not checked: external_redirects is not configured.
   → Set external_redirects.abort to true, or override to a route or a URL, and list the hosts the application redirects to in allow_list.

TXT;

        self::assertStringStartsWith($expected, $tester->getDisplay());
    }

    /**
     * @dataProvider provideFailOn
     *
     * @param array<string, mixed> $config
     */
    public function testFailOn(array $config, string $failOn, int $status): void
    {
        self::assertSame($status, $this->execute($config, ['--fail-on' => $failOn])->getStatusCode());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, int}>
     */
    public static function provideFailOn(): iterable
    {
        $unsafeEval = self::INFO_ONLY;
        $unsafeEval['csp']['enforce']['script-src'] = ['self', 'unsafe-eval'];

        yield 'warnings, failing on errors' => [[], 'error', Command::SUCCESS];
        yield 'warnings, failing on warnings' => [[], 'warning', Command::FAILURE];
        yield 'an error, failing on errors' => [$unsafeEval, 'error', Command::FAILURE];
        yield 'info, failing on warnings' => [self::INFO_ONLY, 'warning', Command::SUCCESS];
        yield 'info, failing on info' => [self::INFO_ONLY, 'info', Command::FAILURE];
        yield 'an error, never failing' => [$unsafeEval, 'none', Command::SUCCESS];
    }

    public function testJsonOutput(): void
    {
        $tester = $this->execute(self::INFO_ONLY, ['--format' => 'json']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(['findings' => [[
            'id' => 'external_redirects.missing',
            'level' => 'info',
            'message' => 'Redirects to other sites are not checked: external_redirects is not configured.',
            'recommendation' => 'Set external_redirects.abort to true, or override to a route or a URL, and list the hosts the application redirects to in allow_list.',
        ]]], json_decode($tester->getDisplay(), true, 512, \JSON_THROW_ON_ERROR));
    }

    public function testIgnoreChecksByIdentifierOrGroup(): void
    {
        $tester = $this->execute([], ['--format' => 'json', '--ignore' => ['hsts', 'csp.missing', 'external_redirects.missing']]);

        self::assertSame([
            'nosniff.missing',
            'framing.missing',
            'referrer_policy.missing',
            'permissions_policy.missing',
            'corp.missing',
        ], self::ids($tester->getDisplay()));
    }

    public function testTheJsonFindingsStayAListWhenTheFirstOneIsIgnored(): void
    {
        $tester = $this->execute([], ['--format' => 'json', '--ignore' => ['hsts']]);

        self::assertStringStartsWith("{\n    \"findings\": [\n        {\n            \"id\": \"nosniff.missing\",", $tester->getDisplay());
    }

    public function testTheJsonOutputLeavesTheSlashesUnescaped(): void
    {
        $tester = $this->execute(self::withAnIncompleteIsolation(self::INFO_ONLY), ['--format' => 'json']);

        self::assertStringContainsString('"message": "The path \\"^/embed\\" sends Cross-Origin-Embedder-Policy', $tester->getDisplay());
    }

    public function testIgnoreDoesNotMatchAPartialName(): void
    {
        $tester = $this->execute([], ['--ignore' => ['hst']]);

        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString('Unknown check "hst".', $tester->getDisplay());
    }

    /**
     * 4.0 removes these checks, and refuses to ignore a check it does not know.
     *
     * @group legacy
     *
     * @dataProvider provideIgnoredChecksRemovedIn40
     */
    public function testIgnoringACheckRemovedIn40IsDeprecated(string $ignored, string $removed): void
    {
        $tester = null;

        $deprecations = self::collectDeprecations(function () use ($ignored, &$tester): void {
            $tester = $this->execute(self::INFO_ONLY, ['--format' => 'json', '--ignore' => [$ignored]], null, true);
        });

        $message = \sprintf('Ignoring "%s" with the "nelmio:security:check" command is deprecated: 4.0 removes the "%s" check, and refuses to ignore a check it does not know. Remove "--ignore=%1$s".', $ignored, $removed);
        self::assertSame(['Since nelmio/security-bundle 3.10.0: '.$message], $deprecations);
        self::assertInstanceOf(CommandTester::class, $tester);
        // the check is still ignored, the output stays valid JSON, and the warning goes to the error output
        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(['external_redirects.missing'], self::ids($tester->getDisplay()));
        self::assertStringContainsString($message, preg_replace('/\s+/', ' ', $tester->getErrorOutput()) ?? '');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideIgnoredChecksRemovedIn40(): iterable
    {
        yield 'xss_protection.enabled' => ['xss_protection.enabled', 'xss_protection.enabled'];
        yield 'the xss_protection group' => ['xss_protection', 'xss_protection.enabled'];
        yield 'framing.allow_from' => ['framing.allow_from', 'framing.allow_from'];
    }

    public function testIgnoringAGroupThat40KeepsIsNotDeprecated(): void
    {
        $tester = null;

        $deprecations = self::collectDeprecations(function () use (&$tester): void {
            $tester = $this->execute([], ['--format' => 'json', '--ignore' => ['framing', 'hsts', 'csp.missing']], null, true);
        });

        self::assertSame([], $deprecations);
        self::assertInstanceOf(CommandTester::class, $tester);
        self::assertNotContains('framing.missing', self::ids($tester->getDisplay()));
        self::assertSame('', $tester->getErrorOutput());
    }

    /**
     * @dataProvider provideInvalidOptions
     *
     * @param array<string, string> $options
     */
    public function testInvalidOptions(array $options, string $error): void
    {
        $tester = $this->execute([], $options);

        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString($error, $tester->getDisplay());
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function provideInvalidOptions(): iterable
    {
        yield 'format' => [['--format' => 'xml'], 'The format must be one of "txt", "json".'];
        yield 'fail-on' => [['--fail-on' => 'notice'], 'The --fail-on option must be one of "error", "warning", "info", "none".'];
    }

    public function testTheSessionCookieIsCheckedWhenSessionsAreEnabled(): void
    {
        $parameters = new ContainerBag(new Container(new FrozenParameterBag([
            'session.storage.options' => ['name' => 'PHPSESSID', 'cookie_secure' => 'auto', 'cookie_httponly' => true, 'cookie_samesite' => 'lax'],
        ])));

        $tester = $this->execute(self::INFO_ONLY, ['--format' => 'json'], $parameters);

        self::assertSame(['session_cookie.prefix', 'external_redirects.missing'], self::ids($tester->getDisplay()));
    }

    public function testTheSessionCookieIsNotCheckedWhenSessionsAreDisabled(): void
    {
        $tester = $this->execute(self::INFO_ONLY, ['--format' => 'json'], new ContainerBag(new Container(new FrozenParameterBag([]))));

        self::assertSame(['external_redirects.missing'], self::ids($tester->getDisplay()));
    }

    public function testTheRoutesThatRelaxAPolicyAreListed(): void
    {
        $tester = $this->executeWithRoutes(['--format' => 'json'], ['video' => RelaxingController::class.'::addSource']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());

        /** @var array{findings: list<array{id: string, level: string, message: string}>} $output */
        $output = json_decode($tester->getDisplay(), true, 512, \JSON_THROW_ON_ERROR);
        self::assertSame(['external_redirects.missing', 'csp.routes'], array_column($output['findings'], 'id'));
        self::assertSame('info', $output['findings'][1]['level']);
        self::assertSame('The route "video" ('.RelaxingController::class.'::addSource()) relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.', $output['findings'][1]['message']);
    }

    public function testTheTextReportListsTheRoutesThatRelaxAPolicy(): void
    {
        $tester = $this->executeWithRoutes([], ['video' => RelaxingController::class.'::addSource']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString(' INFO  csp.routes', $tester->getDisplay());
        self::assertStringContainsString('Errors: 0, warnings: 0, info: 2.', $tester->getDisplay());
        self::assertStringNotContainsString('not read', $tester->getDisplay());
    }

    public function testAnInvalidAttributeFailsTheCommand(): void
    {
        $tester = $this->executeWithRoutes(['--format' => 'json'], [
            'video' => RelaxingController::class.'::addSource',
            'invalid' => RelaxingController::class.'::invalid',
        ]);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame(['csp.routes', 'external_redirects.missing', 'csp.routes'], self::ids($tester->getDisplay()));
    }

    /**
     * @dataProvider provideIgnoredRouteChecks
     */
    public function testTheRouteChecksCanBeIgnored(string $ignored): void
    {
        $tester = $this->executeWithRoutes(['--format' => 'json', '--ignore' => [$ignored]], [
            'video' => RelaxingController::class.'::addSource',
            'framed' => RelaxingController::class.'::sameOrigin',
        ]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(['external_redirects.missing', 'framing.routes'], self::ids($tester->getDisplay()));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideIgnoredRouteChecks(): iterable
    {
        yield 'by identifier' => ['csp.routes'];
        yield 'by group' => ['csp'];
    }

    public function testTheRoutesAreNotReadWhenEveryRouteCheckIsIgnored(): void
    {
        $router = $this->createMock(RouterInterface::class);
        $router->expects(self::never())->method('getRouteCollection');

        $tester = $this->execute(self::INFO_ONLY, ['--format' => 'json', '--ignore' => ['csp', 'framing', 'referrer_policy', 'permissions_policy']], null, false, $router, new RouteChecker(true));

        self::assertSame(['external_redirects.missing'], self::ids($tester->getDisplay()));
    }

    public function testTheControllersNotReadAreListedInVerboseMode(): void
    {
        $routes = ['report' => 'nelmio_security.csp_reporter_controller::indexAction', 'video' => RelaxingController::class.'::addSource'];

        $tester = $this->executeWithRoutes(['--format' => 'txt'], $routes, OutputInterface::VERBOSITY_VERBOSE);

        $display = preg_replace('/\s+/', ' ', $tester->getDisplay()) ?? '';
        self::assertStringContainsString('The controllers of these routes are not read: they are given by a service id rather than by their class, so the attributes they carry are not reviewed. * report: nelmio_security.csp_reporter_controller::indexAction INFO external_redirects.missing', $display);
        self::assertStringNotContainsString('* video', $display);

        $tester = $this->executeWithRoutes(['--format' => 'txt'], $routes);

        self::assertStringNotContainsString('not read', $tester->getDisplay());
    }

    public function testTheRoutesAreNotReviewedWhereTheAttributesDoNotApply(): void
    {
        $routes = ['video' => RelaxingController::class.'::addSource'];

        $tester = $this->executeWithRoutes([], $routes, OutputInterface::VERBOSITY_NORMAL, new RouteChecker(false));

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('The routes are not reviewed: the attributes of controllers apply from PHP 8.0 and Symfony 6.2 on, and this application runs PHP', preg_replace('/\s+/', ' ', $tester->getDisplay()) ?? '');
        self::assertStringNotContainsString('csp.routes', $tester->getDisplay());

        $tester = $this->executeWithRoutes(['--format' => 'json'], $routes, OutputInterface::VERBOSITY_NORMAL, new RouteChecker(false));

        self::assertSame(['external_redirects.missing'], self::ids($tester->getDisplay()));
    }

    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed> $options
     */
    private function execute(array $config, array $options = [], ?ContainerBag $parameters = null, bool $separateErrorOutput = false, ?RouterInterface $router = null, ?RouteChecker $routeChecker = null, int $verbosity = OutputInterface::VERBOSITY_NORMAL): CommandTester
    {
        $processed = (new Processor())->processConfiguration(new Configuration(), [$config]);
        $tester = new CommandTester(new SecurityCheckCommand($processed, $parameters, $router, $routeChecker));
        $tester->execute($options, ['decorated' => false, 'capture_stderr_separately' => $separateErrorOutput, 'verbosity' => $verbosity]);

        return $tester;
    }

    /**
     * Checks the INFO_ONLY configuration and the routes given.
     *
     * @param array<string, mixed>  $options
     * @param array<string, string> $controllers the controller of each route, by name
     */
    private function executeWithRoutes(array $options, array $controllers, int $verbosity = OutputInterface::VERBOSITY_NORMAL, ?RouteChecker $routeChecker = null): CommandTester
    {
        $routes = new RouteCollection();
        foreach ($controllers as $name => $controller) {
            $routes->add($name, new Route('/'.$name, ['_controller' => $controller]));
        }

        $router = $this->createStub(RouterInterface::class);
        $router->method('getRouteCollection')->willReturn($routes);

        return $this->execute(self::INFO_ONLY, $options, null, false, $router, $routeChecker ?? new RouteChecker(true), $verbosity);
    }

    /**
     * Sends Cross-Origin-Embedder-Policy without Cross-Origin-Opener-Policy on /embed: an isolation.incomplete info finding.
     *
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function withAnIncompleteIsolation(array $config): array
    {
        $config['cross_origin_isolation'] = ['enabled' => true, 'paths' => [
            '^/embed' => ['coep' => 'require-corp'],
            '^/.*' => ['corp' => 'same-site'],
        ]];

        return $config;
    }

    /**
     * @return list<string>
     */
    private static function ids(string $json): array
    {
        /** @var array{findings: list<array{id: string}>} $output */
        $output = json_decode($json, true, 512, \JSON_THROW_ON_ERROR);

        return array_column($output['findings'], 'id');
    }

    /**
     * @return list<string>
     */
    private static function collectDeprecations(callable $callback): array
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
