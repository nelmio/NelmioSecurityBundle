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

namespace Nelmio\SecurityBundle\EventListener;

use Symfony\Component\HttpKernel\Event\ResponseEvent;

/**
 * Sends the Reporting-Endpoints header, declaring the endpoints referenced
 * by the CSP `report-to` directive and the cross-origin isolation `report_to` option.
 *
 * @see https://www.w3.org/TR/reporting-1/#header
 */
final class ReportingEndpointsListener
{
    /**
     * @var array<string, string>
     */
    private array $endpoints;

    /**
     * @param array<string, string> $endpoints endpoint name => URL
     */
    public function __construct(array $endpoints)
    {
        $this->endpoints = $endpoints;
    }

    public function onKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest() || [] === $this->endpoints) {
            return;
        }

        $response = $e->getResponse();

        // Do not overwrite the endpoints declared by the application
        if ($response->headers->has('Reporting-Endpoints')) {
            return;
        }

        $response->headers->set('Reporting-Endpoints', self::buildHeaderValue($this->endpoints));
    }

    /**
     * @param array<string, string> $endpoints endpoint name => URL
     */
    public static function buildHeaderValue(array $endpoints): string
    {
        $members = [];
        foreach ($endpoints as $name => $url) {
            // Structured field dictionary whose values are strings
            $members[] = \sprintf('%s="%s"', $name, str_replace(['\\', '"'], ['\\\\', '\\"'], $url));
        }

        return implode(', ', $members);
    }
}
