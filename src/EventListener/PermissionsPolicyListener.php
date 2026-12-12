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
use Nelmio\SecurityBundle\PermissionsPolicy\Mapping;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

/**
 * @author Silas Joisten <silasjoisten@proton.me>
 */
final class PermissionsPolicyListener
{
    /**
     * @var array<string, list<string>|'default'|null>
     */
    private array $policies;

    /**
     * @param array<string, list<string>|'default'|null> $policies the allowlist of each feature, as configured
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
        $changes->seal(HeaderChange::PERMISSIONS_POLICY);

        // The header the application set for this response wins
        if ($response->headers->has('Permissions-Policy')) {
            $changes->drop(HeaderChange::PERMISSIONS_POLICY, 'The response already carries its own Permissions-Policy header, which is left untouched.');

            return;
        }

        $decisive = $changes->decide(HeaderChange::PERMISSIONS_POLICY);
        if ([] === $this->policies && [] === $decisive) {
            return;
        }

        $allowlists = [];
        foreach ($this->policies as $name => $values) {
            $name = str_replace('_', '-', $name);

            if (null === $values) {
                continue;
            }

            $allowlists[$name] = 'default' === $values ? Mapping::get($name) : $values;
        }

        // A change replaces the allowlist of its feature, and leaves the others as configured
        foreach ($decisive as $feature => $change) {
            $allowlists[$feature] = $change->getValue();
            $change->setOutcome(HeaderChange::APPLIED);
        }

        $policies = [];
        foreach ($allowlists as $name => $values) {
            $policies[] = \sprintf('%s=(%s)', $name, implode(' ', HeaderChange::formatAllowlist(array_values($values))));
        }

        $response->headers->set('Permissions-Policy', implode(', ', $policies));
    }
}
