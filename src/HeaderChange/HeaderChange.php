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

use Nelmio\SecurityBundle\PermissionsPolicy\Mapping;

/**
 * A change made to the Permissions-Policy, X-Frame-Options or Referrer-Policy header of a
 * response, checked when it is made.
 *
 * @internal
 */
final class HeaderChange
{
    public const PERMISSIONS_POLICY = 'Permissions-Policy';
    public const FRAME_OPTIONS = 'X-Frame-Options';
    public const REFERRER_POLICY = 'Referrer-Policy';

    public const APPLIED = 'applied';

    /**
     * The values the referrer_policy.policies option accepts.
     */
    public const REFERRER_POLICIES = [
        'no-referrer',
        'no-referrer-when-downgrade',
        'same-origin',
        'origin',
        'strict-origin',
        'origin-when-cross-origin',
        'strict-origin-when-cross-origin',
        'unsafe-url',
        '',
    ];

    private const FRAME_OPTIONS_VALUES = ['DENY', 'SAMEORIGIN', 'ALLOW'];

    /**
     * @var self::PERMISSIONS_POLICY|self::FRAME_OPTIONS|self::REFERRER_POLICY
     */
    private string $header;

    /**
     * The Permissions-Policy feature, or null.
     */
    private ?string $feature;

    /**
     * @var list<string>
     */
    private array $value;

    private string $origin;
    private ?string $outcome = null;

    /**
     * @param self::PERMISSIONS_POLICY|self::FRAME_OPTIONS|self::REFERRER_POLICY $header
     * @param list<string>                                                       $value
     */
    private function __construct(string $header, ?string $feature, array $value, string $origin)
    {
        $this->header = $header;
        $this->feature = $feature;
        $this->value = $value;
        $this->origin = $origin;
    }

    /**
     * Replaces the allowlist of a Permissions-Policy feature.
     *
     * @param mixed  $allowlist "*", "self", "src" or an origin, or a list of them; an empty list disables the feature
     * @param string $origin    what made the change, as the profiler shows it
     *
     * @throws \InvalidArgumentException when the feature is unknown, or a value is not part of an allowlist
     */
    public static function permission(string $feature, $allowlist, string $origin): self
    {
        // The configuration writes the features with underscores
        $feature = str_replace('_', '-', $feature);

        if (!\array_key_exists($feature, Mapping::all())) {
            throw new \InvalidArgumentException(\sprintf('Unknown Permissions-Policy feature "%s".', $feature));
        }

        if (isset(Mapping::deprecated()[$feature])) {
            throw new \InvalidArgumentException(\sprintf('The "%s" Permissions-Policy feature is deprecated: %s.', $feature, Mapping::deprecated()[$feature]));
        }

        if (\is_string($allowlist)) {
            $allowlist = [$allowlist];
        }

        if (!\is_array($allowlist) || array_values($allowlist) !== $allowlist) {
            throw new \InvalidArgumentException(\sprintf('The allowlist of the "%s" Permissions-Policy feature must be a string or a list of strings.', $feature));
        }

        foreach ($allowlist as $value) {
            // An origin is sent between double quotes: a space, a quote or a backslash would end it
            if (!\in_array($value, Mapping::ALLOWED_VALUES, true) && !(\is_string($value) && 1 === preg_match('#^https?://[^\s"\\\\]+$#D', $value))) {
                throw new \InvalidArgumentException(\sprintf('%s is not part of an allowlist of the "%s" Permissions-Policy feature: use "*", "self", "src", or an origin starting with "http://" or "https://", without space, quote or backslash.', \is_string($value) ? '"'.$value.'"' : \gettype($value), $feature));
            }
        }

        return new self(self::PERMISSIONS_POLICY, $feature, $allowlist, $origin);
    }

    /**
     * Replaces the X-Frame-Options header, or removes it with "ALLOW".
     *
     * @param mixed  $value  "DENY", "SAMEORIGIN" or "ALLOW", in any case
     * @param string $origin what made the change, as the profiler shows it
     *
     * @throws \InvalidArgumentException when the value is not one of these
     */
    public static function frameOptions($value, string $origin): self
    {
        $normalized = \is_string($value) ? strtoupper(trim($value)) : null;

        if (null !== $normalized && 0 === strpos($normalized, 'ALLOW-FROM')) {
            throw new \InvalidArgumentException('Browsers ignore "ALLOW-FROM", so any site could display the page in a frame: use "ALLOW", and list the sites allowed to frame the page in the "frame-ancestors" directive of the Content Security Policy.');
        }

        if (null === $normalized || !\in_array($normalized, self::FRAME_OPTIONS_VALUES, true)) {
            throw new \InvalidArgumentException(\sprintf('The X-Frame-Options header takes "DENY", "SAMEORIGIN", or "ALLOW" to send none, %s given.', \is_string($value) ? '"'.$value.'"' : \gettype($value)));
        }

        return new self(self::FRAME_OPTIONS, null, [$normalized], $origin);
    }

    /**
     * Replaces the Referrer-Policy header.
     *
     * @param mixed  $policies a policy, or a list of them: the browser applies the last one it supports
     * @param string $origin   what made the change, as the profiler shows it
     *
     * @throws \InvalidArgumentException when a policy is unknown
     */
    public static function referrerPolicy($policies, string $origin): self
    {
        if (\is_string($policies)) {
            $policies = [$policies];
        }

        if (!\is_array($policies) || [] === $policies || array_values($policies) !== $policies) {
            throw new \InvalidArgumentException('The Referrer-Policy header takes a policy, or a list of policies.');
        }

        foreach ($policies as $policy) {
            if (!\is_string($policy) || !\in_array($policy, self::REFERRER_POLICIES, true)) {
                throw new \InvalidArgumentException(\sprintf('Unknown referrer policy %s. Possible referrer policies are "%s".', \is_string($policy) ? '"'.$policy.'"' : \gettype($policy), implode('", "', self::REFERRER_POLICIES)));
            }
        }

        return new self(self::REFERRER_POLICY, null, $policies, $origin);
    }

    /**
     * @return self::PERMISSIONS_POLICY|self::FRAME_OPTIONS|self::REFERRER_POLICY
     */
    public function getHeader(): string
    {
        return $this->header;
    }

    /**
     * The Permissions-Policy feature the change sets, or null for the other headers.
     */
    public function getFeature(): ?string
    {
        return $this->feature;
    }

    /**
     * The allowlist of the feature, the referrer policies, or the X-Frame-Options value.
     *
     * @return list<string>
     */
    public function getValue(): array
    {
        return $this->value;
    }

    /**
     * The change as the header writes it, for the profiler.
     */
    public function describe(): string
    {
        if (null !== $this->feature) {
            return \sprintf('%s=(%s)', $this->feature, implode(' ', self::formatAllowlist($this->value)));
        }

        return implode(', ', $this->value);
    }

    public function getOrigin(): string
    {
        return $this->origin;
    }

    /**
     * Records what happened to the change, unless it is known already.
     *
     * @param string $outcome self::APPLIED, or why the change was not applied
     */
    public function setOutcome(string $outcome): void
    {
        if (null === $this->outcome) {
            $this->outcome = $outcome;
        }
    }

    public function getOutcome(): ?string
    {
        return $this->outcome;
    }

    /**
     * Quotes the origins of an allowlist, as the header writes them.
     *
     * @param list<string> $allowlist
     *
     * @return list<string>
     */
    public static function formatAllowlist(array $allowlist): array
    {
        return array_map(static fn (string $value): string => \in_array($value, Mapping::ALLOWED_VALUES, true) ? $value : \sprintf('"%s"', $value), $allowlist);
    }
}
