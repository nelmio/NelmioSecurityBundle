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

/**
 * A change to the Content Security Policy of one response, checked when it is made.
 *
 * @internal
 */
final class PolicyChange
{
    public const ADD = 'add';
    public const SET = 'set';
    public const ENFORCE = 'enforce';
    public const REPORT = 'report';

    /**
     * What the outcome of a change applied to a policy is.
     */
    public const APPLIED = 'applied';

    /**
     * The directives whose value is a list of sources, to which add() appends.
     */
    private const SOURCE_LIST_TYPES = [DirectiveSet::TYPE_SRC_LIST, DirectiveSet::TYPE_SRC_LIST_NOFB, DirectiveSet::TYPE_ANCESTOR_SRC_LIST];

    /**
     * The directives deciding where scripts come from: a data: source there runs an injected script.
     */
    private const SCRIPT_DIRECTIVES = ['default-src', 'script-src', 'script-src-elem', 'script-src-attr'];

    /**
     * Keywords add() refuses: they open a directive to everything or change how it works,
     * and 'none' adds nothing. They can still be set with set().
     */
    private const REFUSED_KEYWORDS = ['unsafe-inline', 'unsafe-eval', 'unsafe-hashes', 'strict-dynamic', 'none', 'unsafe-allow-redirects'];

    private string $operation;
    private string $directive;

    /**
     * @var list<string>|true the sources to add, or the value to set
     */
    private $value;

    /**
     * @var list<self::ENFORCE|self::REPORT>
     */
    private array $policies;

    private string $origin;

    /**
     * @var array<self::ENFORCE|self::REPORT, string> self::APPLIED, or why the change was not applied
     */
    private array $outcomes = [];

    /**
     * @param list<string>|true                $value
     * @param list<self::ENFORCE|self::REPORT> $policies
     */
    private function __construct(string $operation, string $directive, $value, array $policies, string $origin)
    {
        $this->operation = $operation;
        $this->directive = $directive;
        $this->value = $value;
        $this->policies = $policies;
        $this->origin = $origin;
    }

    /**
     * Sources to add to a directive that takes a list of sources.
     *
     * @param string|list<string> $sources
     * @param string              $origin  what made the change, as the profiler shows it
     *
     * @throws \InvalidArgumentException when the directive does not take sources, or a source opens it to everything
     */
    public static function add(string $directive, $sources, ?string $policy, string $origin): self
    {
        self::checkDirective($directive);

        if (!\in_array(DirectiveSet::getNames()[$directive], self::SOURCE_LIST_TYPES, true)) {
            throw new \InvalidArgumentException(\sprintf('The "%s" CSP directive does not take a list of sources: set its value instead.', $directive));
        }

        $sources = self::readTokens($sources, $directive, false);
        foreach ($sources as $source) {
            self::checkSourceToAdd($source, $directive);
        }

        $parser = new ContentSecurityPolicyParser();
        $normalized = [];
        foreach ($sources as $source) {
            $normalized[] = (string) $parser->parseSourceList([$source], $directive);
        }

        return new self(self::ADD, $directive, $normalized, self::readPolicies($policy), $origin);
    }

    /**
     * A value replacing the one of a directive: its sources or tokens, or true for a directive
     * that takes no value.
     *
     * @param string|list<string>|true $value
     * @param string                   $origin what made the change, as the profiler shows it
     *
     * @throws \InvalidArgumentException when the value does not fit the directive
     */
    public static function set(string $directive, $value, ?string $policy, string $origin): self
    {
        self::checkDirective($directive);
        $type = DirectiveSet::getNames()[$directive];

        if (true === $value) {
            if (!\in_array($type, [DirectiveSet::TYPE_NO_VALUE, DirectiveSet::TYPE_SANDBOX], true)) {
                throw new \InvalidArgumentException(\sprintf('The "%s" CSP directive takes a value: true only fits the directives that take none, such as "upgrade-insecure-requests".', $directive));
            }

            return new self(self::SET, $directive, true, self::readPolicies($policy), $origin);
        }

        if (DirectiveSet::TYPE_NO_VALUE === $type) {
            throw new \InvalidArgumentException(\sprintf('The "%s" CSP directive takes no value: set it to true.', $directive));
        }

        $tokens = self::readTokens($value, $directive, true);
        foreach ($tokens as $token) {
            if (0 === strcasecmp(trim($token, "'"), 'unsafe-allow-redirects')) {
                throw new \InvalidArgumentException('The "unsafe-allow-redirects" CSP keyword was removed from the specification with the "navigate-to" directive: browsers ignore it.');
            }
        }

        return new self(self::SET, $directive, $tokens, self::readPolicies($policy), $origin);
    }

    public function getOperation(): string
    {
        return $this->operation;
    }

    public function getDirective(): string
    {
        return $this->directive;
    }

    /**
     * The sources to add, keywords quoted; none for a change setting a value.
     *
     * @return list<string>
     */
    public function getSources(): array
    {
        return self::ADD === $this->operation && true !== $this->value ? $this->value : [];
    }

    /**
     * The value to set, keywords quoted, as DirectiveSet::setDirective() takes it.
     *
     * @return string|true
     */
    public function getValue()
    {
        return true === $this->value ? true : (string) (new ContentSecurityPolicyParser())->parseSourceList($this->value, $this->directive);
    }

    /**
     * @param self::ENFORCE|self::REPORT $policy
     */
    public function concerns(string $policy): bool
    {
        return \in_array($policy, $this->policies, true);
    }

    /**
     * @return list<self::ENFORCE|self::REPORT>
     */
    public function getPolicies(): array
    {
        return $this->policies;
    }

    public function getOrigin(): string
    {
        return $this->origin;
    }

    /**
     * Records what happened to the change in a policy, unless it is known already.
     *
     * @param self::ENFORCE|self::REPORT $policy
     * @param string                     $outcome self::APPLIED, or why the change was not applied
     */
    public function setOutcome(string $policy, string $outcome): void
    {
        if ($this->concerns($policy) && !isset($this->outcomes[$policy])) {
            $this->outcomes[$policy] = $outcome;
        }
    }

    /**
     * @return array<self::ENFORCE|self::REPORT, string>
     */
    public function getOutcomes(): array
    {
        $outcomes = [];
        foreach ($this->policies as $policy) {
            if (isset($this->outcomes[$policy])) {
                $outcomes[$policy] = $this->outcomes[$policy];
            }
        }

        return $outcomes;
    }

    private static function checkDirective(string $directive): void
    {
        if (!\array_key_exists($directive, DirectiveSet::getNames())) {
            throw new \InvalidArgumentException(\sprintf('Unknown CSP directive "%s".', $directive));
        }

        if (isset(DirectiveSet::getDeprecatedNames()[$directive])) {
            throw new \InvalidArgumentException(\sprintf('The "%s" CSP directive is deprecated: %s.', $directive, DirectiveSet::getDeprecatedNames()[$directive]));
        }
    }

    /**
     * Reads the sources or tokens of a value: a list, or a string. A string given to set() may
     * hold several, separated by spaces, as in the header; each source given to add() is one.
     *
     * @param mixed $value
     *
     * @return list<string>
     */
    private static function readTokens($value, string $directive, bool $splitSpaces): array
    {
        if (\is_string($value) && $splitSpaces) {
            $value = preg_split('/[ \t]+/', trim($value, " \t"), -1, \PREG_SPLIT_NO_EMPTY);
        } elseif (\is_string($value)) {
            $value = [$value];
        }

        if (!\is_array($value) || [] === $value || array_values($value) !== $value) {
            throw new \InvalidArgumentException(\sprintf('The value of the "%s" CSP directive must be a string or a list of strings, and not empty.', $directive));
        }

        $tokens = [];
        foreach ($value as $token) {
            if (!\is_string($token) || '' === $token) {
                throw new \InvalidArgumentException(\sprintf('The value of the "%s" CSP directive must be a string or a list of strings, and not empty.', $directive));
            }

            // A ";" starts another directive and a "," another policy; a space would bring other sources
            if (1 === preg_match('/[\s;,\x00-\x1f\x7f]/', $token)) {
                throw new \InvalidArgumentException(\sprintf('"%s" is not a source of the "%s" CSP directive: a source holds no space, ";", "," or control character.', $token, $directive));
            }

            $tokens[] = $token;
        }

        return $tokens;
    }

    private static function checkSourceToAdd(string $source, string $directive): void
    {
        $keyword = strtolower(trim($source, "'"));

        if (\in_array($keyword, self::REFUSED_KEYWORDS, true)) {
            throw new \InvalidArgumentException(\sprintf('"%s" cannot be added to the "%s" CSP directive: add the sources a page needs, or set the whole value of the directive to make such a change.', $source, $directive));
        }

        if (0 === strpos($keyword, 'nonce-')) {
            throw new \InvalidArgumentException(\sprintf('"%s" cannot be added to the "%s" CSP directive: a nonce must change with each response, use the one of the response instead (csp_nonce(), or getCspNonce() of the SecurityHeaders service).', $source, $directive));
        }

        // "*", or any host of a scheme: the directive would allow any source
        if (1 === preg_match('#^(?:[a-z][a-z0-9+.-]*://)?\*(?::(?:\d+|\*))?(?:/.*)?$#i', $source) || 1 === preg_match('#^(?:https?|wss?):$#i', $source)) {
            throw new \InvalidArgumentException(\sprintf('"%s" cannot be added to the "%s" CSP directive: it allows any host. Add the hosts a page needs, or set the whole value of the directive to make such a change.', $source, $directive));
        }

        if (0 === strcasecmp($source, 'data:') && \in_array($directive, self::SCRIPT_DIRECTIVES, true)) {
            throw new \InvalidArgumentException(\sprintf('"data:" cannot be added to the "%s" CSP directive: an injected <script src="data:..."> would run.', $directive));
        }
    }

    /**
     * @return list<self::ENFORCE|self::REPORT>
     */
    private static function readPolicies(?string $policy): array
    {
        if (null === $policy) {
            return [self::ENFORCE, self::REPORT];
        }

        if (self::ENFORCE !== $policy && self::REPORT !== $policy) {
            throw new \InvalidArgumentException(\sprintf('The policy to change is "enforce", "report", or null for both, "%s" given.', $policy));
        }

        return [$policy];
    }
}
