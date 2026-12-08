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

namespace Nelmio\SecurityBundle\Controller;

use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\ExceptionInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\Filter;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\Logger;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final class ContentSecurityPolicyController
{
    private Logger $logger;
    private Filter $filter;
    private EventDispatcherInterface $dispatcher;
    private bool $knownFieldsOnly;

    /**
     * @param bool $knownFieldsOnly whether the reports only keep the fields the specification defines, as they always do in 4.0, where this argument is removed
     */
    public function __construct(Logger $logger, EventDispatcherInterface $dispatcher, Filter $filter, bool $knownFieldsOnly = false)
    {
        $this->knownFieldsOnly = $knownFieldsOnly;
        $this->logger = $logger;
        $this->filter = $filter;
        $this->dispatcher = $dispatcher;
    }

    public function indexAction(Request $request): Response
    {
        try {
            $reports = Report::allFromRequest($request, $this->knownFieldsOnly);
        } catch (ExceptionInterface $e) {
            $this->logger->getLogger()->notice($e->getMessage());

            return new Response($e->getMessage(), $e->getCode());
        }

        // The Reporting API delivers the reports in batches
        foreach ($reports as $report) {
            if ($this->filter->filter($request, $report)) {
                continue;
            }

            $this->dispatcher->dispatch(new ReportEvent($report));

            $this->logger->log($report);
        }

        return new Response('', 204);
    }
}
