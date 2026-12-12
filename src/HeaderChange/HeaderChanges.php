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

namespace Nelmio\SecurityBundle\HeaderChange;

use Symfony\Component\HttpFoundation\Request;

/**
 * The changes made to the Permissions-Policy, X-Frame-Options and Referrer-Policy headers of a
 * response, kept on its main request: they end with it, and do not carry over to the next
 * request of a long-running process.
 *
 * @internal
 */
final class HeaderChanges
{
    private const ATTRIBUTE = '_nelmio_security_header_changes';

    /**
     * @var list<HeaderChange>
     */
    private array $changes = [];

    /**
     * The headers already built.
     *
     * @var array<string, true>
     */
    private array $sealed = [];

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
     * @throws \LogicException once the header of the response is built
     */
    public function add(HeaderChange $change): void
    {
        if (isset($this->sealed[$change->getHeader()])) {
            throw new \LogicException(\sprintf('The %s header of the response is already built: the change made by %s would be lost. Make it before the response is sent.', $change->getHeader(), $change->getOrigin()));
        }

        $this->changes[] = $change;
    }

    /**
     * @return list<HeaderChange>
     */
    public function all(): array
    {
        return $this->changes;
    }

    /**
     * The changes that decide the header, the last one made for each Permissions-Policy feature or
     * for the whole header, by feature (an empty string for the other headers). The changes they
     * replace are recorded as such.
     *
     * @param HeaderChange::PERMISSIONS_POLICY|HeaderChange::FRAME_OPTIONS|HeaderChange::REFERRER_POLICY $header
     *
     * @return array<string, HeaderChange>
     */
    public function decide(string $header): array
    {
        $decisive = [];
        foreach ($this->changes as $change) {
            if ($header !== $change->getHeader()) {
                continue;
            }

            $key = $change->getFeature() ?? '';
            if (isset($decisive[$key])) {
                $decisive[$key]->setOutcome(\sprintf('Replaced by the change made by %s.', $change->getOrigin()));
            }
            $decisive[$key] = $change;
        }

        return $decisive;
    }

    /**
     * Records why the changes made to a header were not applied.
     *
     * @param HeaderChange::PERMISSIONS_POLICY|HeaderChange::FRAME_OPTIONS|HeaderChange::REFERRER_POLICY $header
     */
    public function drop(string $header, string $reason): void
    {
        foreach ($this->changes as $change) {
            if ($header === $change->getHeader()) {
                $change->setOutcome($reason);
            }
        }
    }

    /**
     * Refuses the changes made to a header from now on: it is built.
     *
     * @param HeaderChange::PERMISSIONS_POLICY|HeaderChange::FRAME_OPTIONS|HeaderChange::REFERRER_POLICY $header
     */
    public function seal(string $header): void
    {
        $this->sealed[$header] = true;
    }
}
