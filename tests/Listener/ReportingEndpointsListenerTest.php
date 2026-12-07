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

namespace Nelmio\SecurityBundle\Tests\Listener;

use Nelmio\SecurityBundle\EventListener\ReportingEndpointsListener;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class ReportingEndpointsListenerTest extends ListenerTestCase
{
    /**
     * @param array<string, string> $endpoints
     */
    #[DataProvider('provideEndpoints')]
    public function testHeaderValue(?string $expected, array $endpoints): void
    {
        $response = $this->callListener(new ReportingEndpointsListener($endpoints), new Response(), true);

        $this->assertSame($expected, $response->headers->get('Reporting-Endpoints'));
    }

    public static function provideEndpoints(): array
    {
        return [
            'no endpoint, no header' => [null, []],
            'one endpoint' => ['csp-endpoint="/csp/report"', ['csp-endpoint' => '/csp/report']],
            'several endpoints' => [
                'csp-endpoint="/csp/report", default="https://reports.example.org/?a=1&b=2"',
                ['csp-endpoint' => '/csp/report', 'default' => 'https://reports.example.org/?a=1&b=2'],
            ],
            'quotes and backslashes are escaped' => ['a="/re\"po\\\\rt"', ['a' => '/re"po\rt']],
        ];
    }

    public function testNoHeaderOnSubRequests(): void
    {
        $response = $this->callListener(new ReportingEndpointsListener(['csp-endpoint' => '/csp/report']), new Response(), false);

        $this->assertFalse($response->headers->has('Reporting-Endpoints'));
    }

    public function testAnExistingHeaderIsKept(): void
    {
        $response = new Response();
        $response->headers->set('Reporting-Endpoints', 'app="/app/report"');

        $this->callListener(new ReportingEndpointsListener(['csp-endpoint' => '/csp/report']), $response, true);

        $this->assertSame('app="/app/report"', $response->headers->get('Reporting-Endpoints'));
    }

    private function callListener(ReportingEndpointsListener $listener, Response $response, bool $mainReq): Response
    {
        $listener->onKernelResponse($this->createResponseEvent(Request::create('/'), $mainReq, $response));

        return $response;
    }
}
