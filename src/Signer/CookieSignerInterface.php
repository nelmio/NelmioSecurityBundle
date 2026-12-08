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

namespace Nelmio\SecurityBundle\Signer;

/**
 * Signs cookie values so that a signed value is only valid for the cookie it was issued for.
 */
interface CookieSignerInterface
{
    public function signCookie(string $name, string $value): string;

    /**
     * @return string|null The raw value, or null when the signature is missing or invalid
     */
    public function verifyCookie(string $name, string $signedValue): ?string;
}
