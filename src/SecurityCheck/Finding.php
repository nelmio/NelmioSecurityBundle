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

namespace Nelmio\SecurityBundle\SecurityCheck;

/**
 * @internal
 */
final class Finding
{
    public const ERROR = 'error';
    public const WARNING = 'warning';
    public const INFO = 'info';

    /**
     * Levels, from the most to the least severe.
     */
    public const LEVELS = [self::ERROR, self::WARNING, self::INFO];

    /**
     * @var self::ERROR|self::WARNING|self::INFO
     */
    private string $level;
    private string $id;
    private string $message;
    private string $recommendation;

    /**
     * @param self::ERROR|self::WARNING|self::INFO $level
     */
    public function __construct(string $level, string $id, string $message, string $recommendation)
    {
        $this->level = $level;
        $this->id = $id;
        $this->message = $message;
        $this->recommendation = $recommendation;
    }

    /**
     * @return self::ERROR|self::WARNING|self::INFO
     */
    public function getLevel(): string
    {
        return $this->level;
    }

    public function getId(): string
    {
        return $this->id;
    }

    public function getMessage(): string
    {
        return $this->message;
    }

    public function getRecommendation(): string
    {
        return $this->recommendation;
    }

    /**
     * Whether this finding is at least as severe as the given level.
     */
    public function isAtLeast(string $level): bool
    {
        $rank = array_search($level, self::LEVELS, true);

        return false !== $rank && array_search($this->level, self::LEVELS, true) <= $rank;
    }

    /**
     * @param list<self> $findings
     *
     * @return list<self> the findings, the most severe first, in their order within a level
     */
    public static function sortBySeverity(array $findings): array
    {
        $sorted = [];
        foreach (self::LEVELS as $level) {
            foreach ($findings as $finding) {
                if ($level === $finding->level) {
                    $sorted[] = $finding;
                }
            }
        }

        return $sorted;
    }

    /**
     * @return array{id: string, level: string, message: string, recommendation: string}
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'level' => $this->level,
            'message' => $this->message,
            'recommendation' => $this->recommendation,
        ];
    }
}
