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

use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

/**
 * @author Andrej Hudec <pulzarraider@gmail.com>
 */
final class ReferrerPolicyListener
{
    /**
     * @var list<string>
     */
    private array $policies;

    /**
     * @param list<string> $policies
     */
    public function __construct(array $policies)
    {
        $this->policies = $policies;
    }

    public function onKernelResponse(ResponseEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $response = $e->getResponse();

        // The header is decided now: a change made later would be lost
        $changes = HeaderChanges::of($e->getRequest());
        $changes->seal(HeaderChange::REFERRER_POLICY);

        // The header the application set for this response wins
        if ($response->headers->has('Referrer-Policy')) {
            $changes->drop(HeaderChange::REFERRER_POLICY, 'The response already carries its own Referrer-Policy header, which is left untouched.');

            return;
        }

        $policies = $this->policies;
        $change = $changes->decide(HeaderChange::REFERRER_POLICY)[''] ?? null;
        if (null !== $change) {
            $policies = $change->getValue();
            $change->setOutcome(HeaderChange::APPLIED);
        }

        $response->headers->set('Referrer-Policy', implode(', ', $policies));
    }
}
