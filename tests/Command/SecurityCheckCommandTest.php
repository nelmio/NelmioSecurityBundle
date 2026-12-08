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
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ParameterBag\ContainerBag;
use Symfony\Component\DependencyInjection\ParameterBag\FrozenParameterBag;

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

    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed> $options
     */
    private function execute(array $config, array $options = [], ?ContainerBag $parameters = null, bool $separateErrorOutput = false): CommandTester
    {
        $processed = (new Processor())->processConfiguration(new Configuration(), [$config]);
        $tester = new CommandTester(new SecurityCheckCommand($processed, $parameters));
        $tester->execute($options, ['decorated' => false, 'capture_stderr_separately' => $separateErrorOutput]);

        return $tester;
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
