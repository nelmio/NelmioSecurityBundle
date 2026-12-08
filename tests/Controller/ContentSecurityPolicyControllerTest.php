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

namespace Nelmio\SecurityBundle\Tests\Controller;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\DomainsNoiseDetector;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\LogFormatter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\Logger;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent;
use Nelmio\SecurityBundle\Controller\ContentSecurityPolicyController;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;

class ContentSecurityPolicyControllerTest extends TestCase
{
    /**
     * @var list<string|null>
     */
    private array $dispatched = [];

    /**
     * @var list<array{level: mixed, message: string}>
     */
    private array $logs = [];

    /**
     * @var list<array<string, mixed>>
     */
    private array $dispatchedData = [];

    public function testEveryReportOfAReportingApiBatchIsHandled(): void
    {
        $response = $this->createController()->indexAction($this->createReportingApiRequest([
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'https://evil.example.com/a.js', 'effectiveDirective' => 'script-src-elem']],
            ['type' => 'deprecation', 'body' => ['id' => 'foo']],
            // Dismissed by the noise detector, the next ones must still be handled
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'https://translate.google.com/a.js', 'effectiveDirective' => 'script-src']],
            ['type' => 'csp-violation', 'body' => ['blockedURL' => 'inline', 'effectiveDirective' => 'style-src']],
        ]));

        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame(['https://evil.example.com/a.js', 'inline'], $this->dispatched);
        $this->assertCount(2, $this->logs);
        $this->assertSame('warning', $this->logs[0]['level']);
    }

    public function testAnOversizedReportingApiBatchIsHandledUpToTheLimit(): void
    {
        $batch = [];
        for ($i = 0; $i < 250; ++$i) {
            $batch[] = ['type' => 'csp-violation', 'body' => ['blockedURL' => \sprintf('https://evil.example.com/%d.js', $i), 'effectiveDirective' => 'script-src-elem']];
        }

        $response = $this->createController()->indexAction($this->createReportingApiRequest($batch));

        $this->assertSame(204, $response->getStatusCode());
        $this->assertCount(100, $this->dispatched);
        $this->assertCount(100, $this->logs);
    }

    public function testAReportingApiBatchWithoutCspViolationIsAccepted(): void
    {
        $response = $this->createController()->indexAction($this->createReportingApiRequest([
            ['type' => 'deprecation', 'body' => ['id' => 'foo']],
        ]));

        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame([], $this->dispatched);
        $this->assertSame([], $this->logs);
    }

    public function testAReportUriPayloadIsHandled(): void
    {
        $response = $this->createController()->indexAction(new Request([], [], [], [], [], [], '{"csp-report":{"blocked-uri":"https://evil.example.com/a.js","effective-directive":"script-src"}}'));

        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame(['https://evil.example.com/a.js'], $this->dispatched);
        $this->assertCount(1, $this->logs);
    }

    public function testAReportUriPayloadOnlyKeepsItsKnownFieldsWhenAskedTo(): void
    {
        $request = new Request([], [], [], [], [], [], json_encode(['csp-report' => [
            'blocked-uri' => 'https://evil.example.com/a.js',
            'effective-directive' => 'script-src',
            'vendor-extension' => ['a' => [1, 2, 3]],
        ]], \JSON_THROW_ON_ERROR));

        $response = $this->createController(true)->indexAction($request);

        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame([['blocked-uri' => 'https://evil.example.com/a.js', 'effective-directive' => 'script-src']], $this->dispatchedData);
    }

    /**
     * @group legacy
     */
    public function testAReportUriPayloadIsKeptAsSentByDefault(): void
    {
        $request = new Request([], [], [], [], [], [], json_encode(['csp-report' => [
            'blocked-uri' => 'https://evil.example.com/a.js',
            'effective-directive' => 'script-src',
            'vendor-extension' => ['a' => [1, 2, 3]],
        ]], \JSON_THROW_ON_ERROR));

        $response = $this->createController()->indexAction($request);

        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame([[
            'blocked-uri' => 'https://evil.example.com/a.js',
            'effective-directive' => 'script-src',
            'vendor-extension' => ['a' => [1, 2, 3]],
        ]], $this->dispatchedData);
    }

    public function testAnInvalidPayloadIsRefused(): void
    {
        $response = $this->createController()->indexAction(new Request([], [], [], [], [], [], '{"foo":"bar"}'));

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame([], $this->dispatched);
        $this->assertSame([['level' => 'notice', 'message' => 'Content-Security-Policy Endpoint called without "csp-report" data']], $this->logs);
    }

    private function createController(?bool $knownFieldsOnly = null): ContentSecurityPolicyController
    {
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(ReportEvent::class, function (ReportEvent $event): void {
            $this->dispatched[] = $event->getReport()->getUri();
            $this->dispatchedData[] = $event->getReport()->getData();
        });

        $logs = &$this->logs;
        $psrLogger = new class($logs) extends AbstractLogger {
            /**
             * @var list<array{level: mixed, message: string}>
             */
            private array $logs;

            /**
             * @param list<array{level: mixed, message: string}> $logs
             */
            public function __construct(array &$logs)
            {
                $this->logs = &$logs;
            }

            /**
             * @param mixed              $level
             * @param string|\Stringable $message
             * @param mixed[]            $context
             */
            public function log($level, $message, array $context = []): void
            {
                $this->logs[] = ['level' => $level, 'message' => (string) $message];
            }
        };

        $logger = new Logger($psrLogger, new LogFormatter(), 'warning');
        $filter = new Filter([new DomainsNoiseDetector()]);

        if (null === $knownFieldsOnly) {
            return new ContentSecurityPolicyController($logger, $dispatcher, $filter);
        }

        return new ContentSecurityPolicyController($logger, $dispatcher, $filter, $knownFieldsOnly);
    }

    /**
     * @param list<mixed> $reports
     */
    private function createReportingApiRequest(array $reports): Request
    {
        $request = new Request([], [], [], [], [], [], json_encode($reports, \JSON_THROW_ON_ERROR));
        $request->headers->set('Content-Type', Report::REPORTING_API_CONTENT_TYPE);

        return $request;
    }
}
