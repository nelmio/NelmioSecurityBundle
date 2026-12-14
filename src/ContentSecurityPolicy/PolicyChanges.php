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

namespace Nelmio\SecurityBundle\ContentSecurityPolicy;

use Symfony\Component\HttpFoundation\Request;

/**
 * The changes made to the Content Security Policy of a response, kept on its main request: they
 * end with it, and do not carry over to the next request of a long-running process.
 *
 * @internal
 */
final class PolicyChanges
{
    private const ATTRIBUTE = '_nelmio_security_csp_changes';

    /**
     * @var list<PolicyChange>
     */
    private array $changes = [];
    private bool $sealed = false;

    /**
     * The changes of the response to the given request, created on first use.
     */
    public static function of(Request $request): self
    {
        $changes = $request->attributes->get(self::ATTRIBUTE);
        if (!$changes instanceof self) {
            $changes = new self();
            $request->attributes->set(self::ATTRIBUTE, $changes);
        }

        return $changes;
    }

    /**
     * The changes of the response to the given request, if any was made.
     */
    public static function find(Request $request): ?self
    {
        $changes = $request->attributes->get(self::ATTRIBUTE);

        return $changes instanceof self ? $changes : null;
    }

    /**
     * @throws \LogicException once the policy of the response is built
     */
    public function add(PolicyChange $change): void
    {
        if ($this->sealed) {
            throw new \LogicException(\sprintf('The Content Security Policy of the response is already built: the change made by %s would be lost. Make it before the response is sent, not from a template streamed after it.', $change->getOrigin()));
        }

        $this->changes[] = $change;
    }

    /**
     * @return list<PolicyChange>
     */
    public function all(): array
    {
        return $this->changes;
    }

    /**
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $policy
     */
    public function concern(string $policy): bool
    {
        foreach ($this->changes as $change) {
            if ($change->concerns($policy)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Applies to a policy the changes made to it, in the order they were made.
     *
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $policy
     */
    public function applyTo(DirectiveSet $directiveSet, string $policy): void
    {
        if ($directiveSet->isEmpty()) {
            $this->drop($policy, \sprintf('The %s policy has no directive, and a change does not create it.', PolicyChange::ENFORCE === $policy ? 'enforced' : 'report-only'));

            return;
        }

        foreach ($this->changes as $change) {
            if (!$change->concerns($policy)) {
                continue;
            }

            if (PolicyChange::SET === $change->getOperation()) {
                $directiveSet->setDirective($change->getDirective(), $change->getValue());
                $change->setOutcome($policy, PolicyChange::APPLIED);
            } elseif ($directiveSet->addSources($change->getDirective(), $change->getSources())) {
                $change->setOutcome($policy, PolicyChange::APPLIED);
            } else {
                $change->setOutcome($policy, \sprintf('Neither "%s" nor a directive it falls back to is set: the browser already allows any source, and adding one would restrict it.', $change->getDirective()));
            }
        }
    }

    /**
     * Records why the changes made to a policy were not applied.
     *
     * @param PolicyChange::ENFORCE|PolicyChange::REPORT $policy
     */
    public function drop(string $policy, string $reason): void
    {
        foreach ($this->changes as $change) {
            $change->setOutcome($policy, $reason);
        }
    }

    /**
     * Refuses the changes made from now on: the policy of the response is built.
     */
    public function seal(): void
    {
        $this->sealed = true;
    }
}
