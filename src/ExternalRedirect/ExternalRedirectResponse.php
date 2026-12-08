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

namespace Nelmio\SecurityBundle\ExternalRedirect;

use Symfony\Component\HttpFoundation\RedirectResponse;

class ExternalRedirectResponse extends RedirectResponse
{
    /**
     * @var array<string|array<string, mixed>>
     */
    private array $allowedHosts;

    /**
     * @param array<string|array<string, mixed>> $allowedHosts The hosts allowed in addition to those of the external_redirects.allow_list
     *                                                         option, written as in that option: a host name allowed with its subdomains,
     *                                                         ["example.org" => ["subdomains" => false]] or ["host" => "example.org", "subdomains" => false]
     * @param string[]                           $headers
     */
    public function __construct(string $url, array $allowedHosts, int $status = 302, array $headers = [])
    {
        $this->allowedHosts = $allowedHosts;
        parent::__construct($url, $status, $headers);
    }

    /**
     * @return array<string|array<string, mixed>>
     */
    public function getAllowedHosts(): array
    {
        return $this->allowedHosts;
    }
}
