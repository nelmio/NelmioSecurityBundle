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

namespace Nelmio\SecurityBundle\DataCollector;

/**
 * What the bundle did for one request, as the profiler stores it.
 *
 * @phpstan-type CspRestrictions array{hosts: list<string>, content_types: list<string>, request_matcher: string|null}
 * @phpstan-type Source array{value: string, type: 'keyword'|'unsafe'|'nonce'|'hash'|'source'}
 * @phpstan-type Policy list<array{name: string, sources: list<Source>}>
 * @phpstan-type HeaderState array{name: string, values: list<string>, state: 'sent'|'not_sent'|'disabled', feature: string, hint: string|null}
 * @phpstan-type ViolationReport array{directive: string|null, blocked_uri: string|null, document_uri: string|null, source_file: string|null, line: int|null, column: int|null, sample: string|null, disposition: string|null, dismissed: bool}
 * @phpstan-type FindingData array{id: string, level: string, message: string, recommendation: string}
 * @phpstan-type CspChange array{origin: string, operation: string, directive: string, value: string, outcomes: array<string, string>}
 * @phpstan-type HeaderChangeData array{header: string, change: string, origin: string, outcome: string}
 *
 * @phpstan-import-type RawHeader from ResponseAnalyzer
 * @phpstan-import-type CookieFlags from ResponseAnalyzer
 *
 * @internal
 */
final class SecuritySnapshot
{
    public bool $mainRequest = true;
    public bool $secure = false;
    public bool $redirect = false;
    public string $host = '';
    public ?string $contentType = null;

    /**
     * Whether PHP adds an X-Powered-By header to the response (expose_php).
     */
    public bool $exposePhp = false;

    /**
     * Every header of the response, without Set-Cookie.
     *
     * @var list<RawHeader>
     */
    public array $rawHeaders = [];

    /**
     * The attributes of the cookies of the response, without their value.
     *
     * @var list<CookieFlags>
     */
    public array $cookies = [];

    /**
     * Whether each option sending a header is turned on.
     *
     * @var array<string, bool>
     */
    public array $features = [];

    /**
     * @var CspRestrictions
     */
    public array $cspRestrictions = ['hosts' => [], 'content_types' => [], 'request_matcher' => null];

    /**
     * @var list<HeaderState>
     */
    public array $headers = [];

    /**
     * @var array{enforce: list<Policy>, report: list<Policy>}
     */
    public array $policies = ['enforce' => [], 'report' => []];

    /**
     * Why the bundle sent no policy, when it sent none.
     */
    public ?string $cspSkipReason = null;

    /**
     * The changes made to the Content Security Policy of the response, with their outcome in each
     * policy they concern: "applied", or why they were not.
     *
     * @var list<CspChange>
     */
    public array $cspChanges = [];

    /**
     * The changes made to the Permissions-Policy, X-Frame-Options and Referrer-Policy headers of
     * the response, with their outcome: "applied", or why they were not.
     *
     * @var list<HeaderChangeData>
     */
    public array $headerChanges = [];

    /**
     * @var list<string>
     */
    public array $signedCookieNames = [];

    /**
     * @var list<string>
     */
    public array $issuedCookies = [];

    /**
     * @var list<string>
     */
    public array $rejectedCookies = [];

    /**
     * @var array{error: string|null, items: list<ViolationReport>}|null
     */
    public ?array $reports = null;

    /**
     * @var list<FindingData>
     */
    public array $findings = [];
}
