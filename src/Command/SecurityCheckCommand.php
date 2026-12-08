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

namespace Nelmio\SecurityBundle\Command;

use Nelmio\SecurityBundle\SecurityCheck\ConfigurationChecker;
use Nelmio\SecurityBundle\SecurityCheck\Finding;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\DependencyInjection\ParameterBag\ContainerBagInterface;

/**
 * @internal
 */
final class SecurityCheckCommand extends Command
{
    public const NAME = 'nelmio:security:check';
    public const DESCRIPTION = 'Checks the configuration of the security headers against a recommended baseline';

    private const FORMATS = ['txt', 'json'];
    private const FAIL_ON = [Finding::ERROR, Finding::WARNING, Finding::INFO, 'none'];
    private const STYLES = [
        Finding::ERROR => 'fg=white;bg=red',
        Finding::WARNING => 'fg=black;bg=yellow',
        Finding::INFO => 'fg=black;bg=cyan',
    ];

    /**
     * The checks 4.0 removes, with the deprecated option or value they look at: 4.0 refuses to ignore them.
     */
    private const CHECKS_REMOVED_IN_4_0 = ['framing.allow_from', 'xss_protection.enabled'];

    /**
     * @var array<mixed>
     */
    private array $config;
    private ?ContainerBagInterface $parameters;

    /**
     * @param array<mixed> $config the processed configuration of the bundle
     */
    public function __construct(array $config, ?ContainerBagInterface $parameters = null)
    {
        $this->config = $config;
        $this->parameters = $parameters;

        parent::__construct(self::NAME);
    }

    protected function configure(): void
    {
        $this
            ->setDescription(self::DESCRIPTION)
            ->addOption('format', null, InputOption::VALUE_REQUIRED, 'The output format: txt or json', 'txt')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'The lowest level of finding that makes the command fail: error, warning, info or none', Finding::WARNING)
            ->addOption('ignore', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'A check to skip, by identifier (e.g. hsts.max_age) or group (e.g. hsts)', [])
            ->setHelp(<<<'HELP'
The <info>%command.name%</info> command reviews the configuration of NelmioSecurityBundle,
and of the session cookie, against the baseline of security headers every application
should send.

Only the configuration is read: a header set by the web server, a proxy or a CDN is not
visible here. Skip the checks of those headers with <comment>--ignore</comment>:

  <info>php %command.full_name% --ignore=hsts --ignore=corp.missing</info>

The command fails when a finding reaches the level given to <comment>--fail-on</comment>
(warning by default), which makes it usable in a CI pipeline.
HELP
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        $format = $input->getOption('format');
        if (!\in_array($format, self::FORMATS, true)) {
            $io->error(\sprintf('The format must be one of "%s".', implode('", "', self::FORMATS)));

            return self::INVALID;
        }

        $failOn = $input->getOption('fail-on');
        if (!\is_string($failOn) || !\in_array($failOn, self::FAIL_ON, true)) {
            $io->error(\sprintf('The --fail-on option must be one of "%s".', implode('", "', self::FAIL_ON)));

            return self::INVALID;
        }

        /** @var list<string> $ignored */
        $ignored = $input->getOption('ignore');
        foreach ($ignored as $check) {
            if ([] === self::filterChecks(ConfigurationChecker::CHECKS, [$check])) {
                $io->error(\sprintf('Unknown check "%s". The checks are "%s".', $check, implode('", "', ConfigurationChecker::CHECKS)));

                return self::INVALID;
            }

            // up to 3.10, a filter may only match checks that 4.0 removes
            if ([] === self::filterChecks(array_values(array_diff(ConfigurationChecker::CHECKS, self::CHECKS_REMOVED_IN_4_0)), [$check])) {
                $message = \sprintf('Ignoring "%s" with the "nelmio:security:check" command is deprecated: 4.0 removes the "%s" check, and refuses to ignore a check it does not know. Remove "--ignore=%1$s".', $check, implode('", "', self::filterChecks(self::CHECKS_REMOVED_IN_4_0, [$check])));
                trigger_deprecation('nelmio/security-bundle', '3.10.0', $message);
                // the error output keeps the JSON format readable
                $io->getErrorStyle()->warning($message);
            }
        }

        $findings = array_values(array_filter(
            (new ConfigurationChecker())->check($this->config, $this->getSessionOptions()),
            static function (Finding $finding) use ($ignored): bool {
                return [] === self::filterChecks([$finding->getId()], $ignored);
            }
        ));

        $failed = false;
        foreach ($findings as $finding) {
            $failed = $failed || $finding->isAtLeast($failOn);
        }

        if ('json' === $format) {
            $output->writeln(json_encode(
                ['findings' => array_map(static function (Finding $finding): array {
                    return $finding->toArray();
                }, $findings)],
                \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_THROW_ON_ERROR
            ), OutputInterface::OUTPUT_RAW);

            return $failed ? self::FAILURE : self::SUCCESS;
        }

        $io->title('NelmioSecurityBundle security headers check');
        $io->text([
            'Only the headers this bundle sends, and the session cookie, are checked.',
            'Skip with --ignore the checks of the headers set by the web server, a proxy or a CDN.',
        ]);
        $io->newLine();

        foreach ($findings as $finding) {
            $io->writeln(\sprintf(' <%s> %s </> <info>%s</info>', self::STYLES[$finding->getLevel()], strtoupper($finding->getLevel()), $finding->getId()));
            $io->writeln('   '.OutputFormatter::escape($finding->getMessage()));
            $io->writeln('   <comment>→</comment> '.OutputFormatter::escape($finding->getRecommendation()));
            $io->newLine();
        }

        if ([] === $findings) {
            $io->success('No finding.');

            return self::SUCCESS;
        }

        $counts = array_fill_keys(Finding::LEVELS, 0);
        foreach ($findings as $finding) {
            ++$counts[$finding->getLevel()];
        }
        $summary = \sprintf('Errors: %d, warnings: %d, info: %d.', $counts[Finding::ERROR], $counts[Finding::WARNING], $counts[Finding::INFO]);

        if ($failed) {
            $io->error($summary);

            return self::FAILURE;
        }

        $io->note($summary);

        return self::SUCCESS;
    }

    /**
     * The checks among $checks that match a filter, by identifier or by group.
     *
     * @param list<string> $checks
     * @param list<string> $filters
     *
     * @return list<string>
     */
    private static function filterChecks(array $checks, array $filters): array
    {
        return array_values(array_filter($checks, static function (string $check) use ($filters): bool {
            foreach ($filters as $filter) {
                if ($check === $filter || 0 === strpos($check, $filter.'.')) {
                    return true;
                }
            }

            return false;
        }));
    }

    /**
     * @return array<mixed>|null null when sessions are disabled
     */
    private function getSessionOptions(): ?array
    {
        if (null === $this->parameters || !$this->parameters->has('session.storage.options')) {
            return null;
        }

        $options = $this->parameters->get('session.storage.options');

        return \is_array($options) ? $options : null;
    }
}
