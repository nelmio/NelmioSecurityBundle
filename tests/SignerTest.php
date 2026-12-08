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

namespace Nelmio\SecurityBundle\Tests;

use Nelmio\SecurityBundle\Signer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\UriSigner;

class SignerTest extends TestCase
{
    public function testConstructorShouldVerifyHashAlgo(): void
    {
        $this->expectException('InvalidArgumentException');

        new Signer('secret', 'invalid_hash_algo');
    }

    public function testConstructorShouldVerifyHashLegacyAlgo(): void
    {
        $this->expectException('InvalidArgumentException');

        new Signer('secret', hash_algos()[0], 'invalid_hash_algo');
    }

    public function testShouldVerifyValidSignature(): void
    {
        $signer = new Signer('secret', 'sha1');

        $value = 'foobar';
        $signedValue = $signer->getSignedValue($value);
        $this->assertNotSame($signedValue, $value);

        $this->assertFalse($signer->verifySignedValue($value));
        $this->assertTrue($signer->verifySignedValue($signedValue));
    }

    public function testShouldRejectInvalidSignature(): void
    {
        $signer = new Signer('secret', 'sha1');

        $value = 'foobar';
        $signedValue = $signer->getSignedValue($value, 'fake signature');

        $this->assertFalse($signer->verifySignedValue($signedValue));
    }

    public function testShouldRejectMissingSignature(): void
    {
        $signer = new Signer('secret', 'sha1');

        $this->assertFalse($signer->verifySignedValue('foobar'));
        $this->assertFalse($signer->verifySignedValue('foobar.'));
    }

    public function testThrowsExceptionWithInvalidSignature(): void
    {
        $signer = new Signer('secret', 'sha1');

        $this->expectException(\InvalidArgumentException::class);

        $signer->getVerifiedRawValue('invalid_signed_value');
    }

    public function testSignatureShouldDependOnSecret(): void
    {
        $signer1 = new Signer('secret1', 'sha1');
        $signer2 = new Signer('secret2', 'sha1');

        $this->assertNotSame($signer1->getSignedValue('foobar'), $signer2->getSignedValue('foobar'));
    }

    public function testHandlesValueWithSeparator(): void
    {
        $value = 'foo.bar';

        $signer = new Signer('secret1', 'sha3-256', null, '.');
        $signature = $signer->getSignedValue($value);

        $this->assertTrue($signer->verifySignedValue($signature));
        $this->assertSame($value, $signer->getVerifiedRawValue($signature));
    }

    public function testHandlesCustomSeparator(): void
    {
        $value = 'foobar';

        $signer = new Signer('secret1', 'sha3-256', null, ';');
        $signature = $signer->getSignedValue($value);

        $this->assertTrue($signer->verifySignedValue($signature));
        $this->assertSame($value, $signer->getVerifiedRawValue($signature));
        $this->assertStringContainsString(';', $signature);
    }

    public function testShouldVerifyValidLegacySignature(): void
    {
        // signed with the secret itself, as done before key derivation
        $value = 'foobar.7f5c0e9cb2f07137b1c0249108d5c400a3c39be5';

        $signer = new Signer('secret', 'sha3-256', 'sha1', '.', true);

        $this->assertTrue($signer->verifySignedValue($value));
    }

    public function testShouldRejectInvalidLegacySignature(): void
    {
        $signer = new Signer('secret', 'sha3-256', 'sha256');

        $this->assertFalse($signer->verifySignedValue('foobar.not_a_signature'));
        $this->assertFalse($signer->verifySignedValue('foobar.7f5c0e9cb2f07137b1c0249108d5c400a3c39be5'));
    }

    public function testConstructorShouldRejectEmptySecret(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A non-empty secret is required.');

        new Signer('', 'sha256');
    }

    /**
     * The secret usually is "kernel.secret", which other components use as an HMAC key too:
     * a signature must not be reusable as an HMAC of the value computed with that secret.
     */
    #[DataProvider('provideHashAlgos')]
    public function testSignatureIsNotAPlainHmacOfTheSecret(string $algo): void
    {
        $signer = new Signer('secret', $algo);

        $signedValue = $signer->getSignedValue('foobar');
        $signature = substr($signedValue, \strlen('foobar.'));

        $this->assertNotSame(hash_hmac($algo, 'foobar', 'secret'), $signature);
        $this->assertTrue($signer->verifySignedValue($signedValue));
    }

    public static function provideHashAlgos(): array
    {
        return [['sha1'], ['sha256'], ['sha3-256']];
    }

    public function testSignatureCannotBeTurnedIntoASignedUri(): void
    {
        if (!class_exists(UriSigner::class)) {
            $this->markTestSkipped('Requires symfony/http-foundation 6.4 or newer.');
        }

        $uri = 'http://localhost/_fragment?_path=_controller%3Dsystem';
        $signer = new Signer('secret', 'sha256');
        $signature = substr($signer->getSignedValue($uri), \strlen($uri) + 1);
        $binarySignature = hex2bin($signature);
        $this->assertIsString($binarySignature);

        $uriSigner = new UriSigner('secret');

        $urlSafeHash = rtrim(strtr(base64_encode($binarySignature), '+/', '-_'), '=');
        $this->assertFalse($uriSigner->check($uri.'&_hash='.$urlSafeHash));
        $this->assertFalse($uriSigner->check($uri.'&_hash='.urlencode(base64_encode($binarySignature))));
    }

    public function testShouldRejectSignatureComputedWithThePlainSecretByDefault(): void
    {
        $signer = new Signer('secret', 'sha1');

        $this->assertFalse($signer->verifySignedValue('foobar.'.hash_hmac('sha1', 'foobar', 'secret')));
    }

    public function testShouldAcceptSignatureComputedWithThePlainSecretWhenEnabled(): void
    {
        $signer = new Signer('secret', 'sha1', null, '.', true);
        $signedValue = 'foobar.'.hash_hmac('sha1', 'foobar', 'secret');

        $this->assertTrue($signer->verifySignedValue($signedValue));
        $this->assertSame('foobar', $signer->getVerifiedRawValue($signedValue));
        $this->assertFalse($signer->verifySignedValue('foobar.'.hash_hmac('sha1', 'foobaz', 'secret')));
    }

    public function testShouldVerifySignedCookie(): void
    {
        $signer = new Signer('secret', 'sha256');

        $signedValue = $signer->signCookie('theme', 'dark.mode');

        $this->assertStringStartsWith('dark.mode.', $signedValue);
        $this->assertSame('dark.mode', $signer->verifyCookie('theme', $signedValue));
    }

    public function testSignedCookieIsBoundToItsName(): void
    {
        $signer = new Signer('secret', 'sha256');

        $this->assertNull($signer->verifyCookie('role', $signer->signCookie('theme', 'admin')));
        $this->assertNotSame($signer->signCookie('role', 'admin'), $signer->signCookie('theme', 'admin'));
        $this->assertNotSame($signer->getSignedValue('admin'), $signer->signCookie('theme', 'admin'));
        $this->assertNull($signer->verifyCookie('theme', $signer->getSignedValue('admin')));
    }

    public function testShouldRejectInvalidSignedCookie(): void
    {
        $signer = new Signer('secret', 'sha256');
        $signedValue = $signer->signCookie('theme', 'dark');

        $this->assertNull($signer->verifyCookie('theme', 'dark'));
        $this->assertNull($signer->verifyCookie('theme', 'dark.'));
        $this->assertNull($signer->verifyCookie('theme', 'light'.substr($signedValue, \strlen('dark'))));
        $this->assertNull($signer->verifyCookie('theme', 'dark.'.hash_hmac('sha256', 'dark', 'secret')));
        $this->assertNull((new Signer('other secret', 'sha256'))->verifyCookie('theme', $signedValue));
    }

    public function testShouldVerifySignedCookieWithLegacyAlgo(): void
    {
        $signedValue = (new Signer('secret', 'sha1'))->signCookie('theme', 'dark');

        $this->assertSame('dark', (new Signer('secret', 'sha3-256', 'sha1'))->verifyCookie('theme', $signedValue));
        $this->assertNull((new Signer('secret', 'sha3-256', 'md5'))->verifyCookie('theme', $signedValue));
        $this->assertNull((new Signer('secret', 'sha3-256'))->verifyCookie('theme', $signedValue));
    }

    public function testShouldVerifyUnboundSignedCookieOnlyWhenEnabled(): void
    {
        $signedValue = 'dark.'.hash_hmac('sha256', 'dark', 'secret');

        $this->assertNull((new Signer('secret', 'sha256'))->verifyCookie('theme', $signedValue));
        $this->assertSame('dark', (new Signer('secret', 'sha256', null, '.', true))->verifyCookie('theme', $signedValue));
    }

    #[DataProvider('provideAlgosWithoutHmac')]
    public function testConstructorShouldRejectAnAlgoThatCannotBeUsedWithHmac(string $algo): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf("The supplied hashing algorithm '%s' is not supported by this system.", $algo));

        new Signer('secret', $algo);
    }

    #[DataProvider('provideAlgosWithoutHmac')]
    public function testConstructorShouldRejectALegacyAlgoThatCannotBeUsedWithHmac(string $algo): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf("The supplied legacy hashing algorithm '%s' is not supported by this system.", $algo));

        new Signer('secret', 'sha256', $algo);
    }

    public static function provideAlgosWithoutHmac(): array
    {
        return [['crc32'], ['adler32'], ['fnv1a64']];
    }

    #[DataProvider('provideHmacAlgos')]
    public function testEveryHmacAlgoSignsAndVerifies(string $algo): void
    {
        $signer = new Signer('secret', $algo);

        $this->assertSame('value', $signer->verifyCookie('name', $signer->signCookie('name', 'value')));
        $this->assertTrue($signer->verifySignedValue($signer->getSignedValue('value')));
    }

    public static function provideHmacAlgos(): iterable
    {
        foreach (hash_hmac_algos() as $algo) {
            yield $algo => [$algo];
        }
    }

    #[DataProvider('provideSeparators')]
    public function testHandlesASeparatorOfAnyLength(string $separator): void
    {
        $signer = new Signer('secret', 'sha256', null, $separator);

        $this->assertSame('value', $signer->verifyCookie('name', $signer->signCookie('name', 'value')));
        $this->assertSame('a'.$separator.'b', $signer->verifyCookie('name', $signer->signCookie('name', 'a'.$separator.'b')));
        $this->assertNull($signer->verifyCookie('name', 'value'.$separator.'0000'));

        $signedValue = $signer->getSignedValue('value');
        $this->assertTrue($signer->verifySignedValue($signedValue));
        $this->assertSame('value', $signer->getVerifiedRawValue($signedValue));
    }

    public static function provideSeparators(): array
    {
        return [
            'one character' => ['.'],
            'two characters' => ['--'],
            'several characters' => ['_sig_'],
            'repeated character' => ['...'],
        ];
    }

    public function testConstructorShouldRejectEmptySeparator(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A non-empty separator is required.');

        new Signer('secret', 'sha256', null, '');
    }
}
