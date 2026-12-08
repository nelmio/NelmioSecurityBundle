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

namespace Nelmio\SecurityBundle;

use Nelmio\SecurityBundle\Signer\CookieSignerInterface;
use Nelmio\SecurityBundle\Signer\SignerInterface;

final class Signer implements SignerInterface, CookieSignerInterface
{
    private string $secret;
    private string $algo;
    private ?string $legacyAlgo;
    private string $separator;
    private bool $acceptLegacySignatures;

    /**
     * @param bool $acceptLegacySignatures Whether to still accept the signatures issued before key derivation
     *                                     was introduced: they are computed with the secret itself and are
     *                                     not bound to a cookie name
     */
    public function __construct(string $secret, string $algo, ?string $legacyAlgo = null, string $separator = '.', bool $acceptLegacySignatures = false)
    {
        if ('' === $secret) {
            throw new \InvalidArgumentException('A non-empty secret is required.');
        }

        if ('' === $separator) {
            throw new \InvalidArgumentException('A non-empty separator is required.');
        }

        $this->secret = $secret;
        $this->algo = $algo;
        $this->legacyAlgo = $legacyAlgo;
        $this->separator = $separator;
        $this->acceptLegacySignatures = $acceptLegacySignatures;

        if (!\in_array($this->algo, hash_hmac_algos(), true)) {
            throw new \InvalidArgumentException(\sprintf("The supplied hashing algorithm '%s' is not supported by this system.", $this->algo));
        }

        if (null !== $this->legacyAlgo && !\in_array($this->legacyAlgo, hash_hmac_algos(), true)) {
            throw new \InvalidArgumentException(\sprintf("The supplied legacy hashing algorithm '%s' is not supported by this system.", $this->legacyAlgo));
        }
    }

    public function getSignedValue(string $value, ?string $signature = null): string
    {
        if (null === $signature) {
            $signature = $this->generateSignature($value, $this->algo, $this->deriveKey('nelmio_security.signer'));
        }

        return $value.$this->separator.$signature;
    }

    public function verifySignedValue(string $signedValue): bool
    {
        [$value, $signature] = $this->splitSignatureFromSignedValue($signedValue);

        if (null === $signature) {
            return false;
        }

        return $this->isSignatureValid($value, $signature, $this->deriveKey('nelmio_security.signer'));
    }

    public function getVerifiedRawValue(string $signedValue): string
    {
        if (!$this->verifySignedValue($signedValue)) {
            throw new \InvalidArgumentException(\sprintf("The signature for '%s' was invalid.", $signedValue));
        }

        $valueSignatureTuple = $this->splitSignatureFromSignedValue($signedValue);

        return $valueSignatureTuple[0];
    }

    public function signCookie(string $name, string $value): string
    {
        return $value.$this->separator.$this->generateSignature($value, $this->algo, $this->deriveCookieKey($name));
    }

    public function verifyCookie(string $name, string $signedValue): ?string
    {
        [$value, $signature] = $this->splitSignatureFromSignedValue($signedValue);

        if (null === $signature || !$this->isSignatureValid($value, $signature, $this->deriveCookieKey($name))) {
            return null;
        }

        return $value;
    }

    /**
     * The secret is never used as an HMAC key directly: it usually is "kernel.secret", that other
     * components use as a key too, and a signature issued here must be of no use to them.
     */
    private function deriveKey(string $purpose): string
    {
        return hash_hmac('sha256', $purpose, $this->secret, true);
    }

    private function deriveCookieKey(string $name): string
    {
        return $this->deriveKey('nelmio_security.signed_cookie:'.$name);
    }

    private function isSignatureValid(string $value, string $signature, string $key): bool
    {
        $keys = [$key];
        if ($this->acceptLegacySignatures) {
            $keys[] = $this->secret;
        }

        foreach ($keys as $candidateKey) {
            if (hash_equals($this->generateSignature($value, $this->algo, $candidateKey), $signature)) {
                return true;
            }

            if (null !== $this->legacyAlgo && hash_equals($this->generateSignature($value, $this->legacyAlgo, $candidateKey), $signature)) {
                return true;
            }
        }

        return false;
    }

    private function generateSignature(string $value, string $algo, string $key): string
    {
        return hash_hmac($algo, $value, $key);
    }

    /**
     * @return array{string, string|null}
     */
    private function splitSignatureFromSignedValue(string $signedValue): array
    {
        $pos = strrpos($signedValue, $this->separator);
        if (false === $pos) {
            return [$signedValue, null];
        }

        return [substr($signedValue, 0, $pos), substr($signedValue, $pos + \strlen($this->separator))];
    }
}
