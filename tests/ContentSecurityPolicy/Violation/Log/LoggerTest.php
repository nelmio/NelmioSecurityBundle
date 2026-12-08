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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy\Violation\Log;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\LogFormatterInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\Logger;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

final class LoggerTest extends TestCase
{
    #[DataProvider('provideUserAgents')]
    public function testAReportIsLoggedWithItsDataAndUserAgent(?string $userAgent): void
    {
        $psrLogger = new class extends AbstractLogger {
            /**
             * @var list<array{mixed, string, mixed[]}>
             */
            public array $records = [];

            /**
             * @param mixed              $level
             * @param string|\Stringable $message
             * @param mixed[]            $context
             */
            public function log($level, $message, array $context = []): void
            {
                $this->records[] = [$level, (string) $message, $context];
            }
        };
        $formatter = new class implements LogFormatterInterface {
            public function format(Report $report): string
            {
                return 'Blocked '.$report->getUri();
            }
        };
        $data = ['blocked-uri' => 'https://evil.example.com/a.js', 'effective-directive' => 'script-src'];

        (new Logger($psrLogger, $formatter, 'error'))->log(new Report($data, $userAgent));

        self::assertSame([[
            'error',
            'Blocked https://evil.example.com/a.js',
            ['csp-report' => $data, 'user-agent' => $userAgent],
        ]], $psrLogger->records);
    }

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function provideUserAgents(): iterable
    {
        yield 'with a user agent' => ['Mozilla/5.0 (X11; Linux x86_64)'];
        yield 'without a user agent' => [null];
    }
}
