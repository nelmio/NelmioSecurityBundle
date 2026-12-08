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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy;

use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ShaComputerTest extends TestCase
{
    public function testInvalidType(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ShaComputer('non_supported_type');
    }

    #[DataProvider('provideSupportedTypes')]
    public function testEachSupportedTypeComputesItsHash(string $type, string $scriptHash, string $styleHash): void
    {
        $shaComputer = new ShaComputer($type);

        $this->assertSame($scriptHash, $shaComputer->computeForScript('<script>console.log("hello");</script>'));
        $this->assertSame($styleHash, $shaComputer->computeForStyle('<style>body { color: red; }</style>'));
        // a second hash from the same computer
        $this->assertSame($scriptHash, $shaComputer->computeForScript('<script>console.log("hello");</script>'));
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function provideSupportedTypes(): iterable
    {
        // checked against "openssl dgst -<type> -binary | base64"
        yield 'sha256' => [
            'sha256',
            'sha256-N4H5TqgSuzNDfekEngS8OvQaDnOXFksFc3nAjDsKxIk=',
            'sha256-XeYlw2NVzOfB1UCIJqCyGr+0n7bA4fFslFpvKu84IAw=',
        ];
        yield 'sha384' => [
            'sha384',
            'sha384-ym/3cF/gAcW1/eerNQGFaOSOuU2LHI6RYvChaVur/G+PkVozZ5Zo8Uu5R2S2zm7C',
            'sha384-BN8siYsJqlPeNsRFs2pYbTW0uiUBy9v6JVVKpHaS+KNqD0ZFotD5OFKMkI6/s6sb',
        ];
        yield 'sha512' => [
            'sha512',
            'sha512-c5g0DxEoVwcCaB+QWnJdD75P2yC4xvGgTcS1WLgjrZc1zSzhcJ/U4kP4y92KvrbcUU9c+9GM73aMcrLd/z94vQ==',
            'sha512-60QiQ5Xeq9SXCuHZZ3ofhBfWIkYosttDHK79pf1J8KRBKUlc6msh/9Ukwgt+77R+ReCj19Xd7DjkJuLMZr2RiA==',
        ];
    }

    #[DataProvider('provideValidScriptCode')]
    public function testComputeScript(string $expected, string $code): void
    {
        $shaComputer = new ShaComputer('sha256');
        $this->assertSame($expected, $shaComputer->computeForScript($code));
    }

    public static function provideValidScriptCode(): array
    {
        $mdMultiline = 'sha256-FJZognZIK0t5xLh8JBt4m/9rjpkYa4lTySrcUdRWHPM=';
        $md = 'sha256-lClGOfcWqtQdAvO3zCRzZEg/4RmOMbr9/V54QO76j/A=';

        return [
            [$mdMultiline, "

            <script>
            console.log('hello world!');
            </script>

            "],
            [$md, "<script>console.log('hello world!');</script>"],
            [$md, "<script crossorigin=\"anonymous\">console.log('hello world!');</script>"],
            [$md, "<SCRIPT>console.log('hello world!');</SCRIPT>"],
            [$md, "<SCRIPT crossorigin=\"anonymous\">console.log('hello world!');</SCRIPT>"],
        ];
    }

    #[DataProvider('provideValidStyleCode')]
    public function testComputeStyle(string $expected, string $code): void
    {
        $shaComputer = new ShaComputer('sha256');
        $this->assertSame($expected, $shaComputer->computeForStyle($code));
    }

    public static function provideValidStyleCode(): array
    {
        $mdMultiline = 'sha256-VbDrDAWYPqj9uExrJNmpK8bKIArMizR2+jcPhqSXO8M=';
        $md = 'sha256-dmskSo+yqoLHXIXCFWnQJvCkjkJJmENqTDRi5+il2Yw=';

        return [
            [$mdMultiline, '

            <style>
                body {
                    background-color: black;
                }
            </style>

            '],
            [$md, '<style>body { background-color: black; }</style>'],
            [$md, '<style type="text/css">body { background-color: black; }</style>'],
            [$md, '<STYLE>body { background-color: black; }</STYLE>'],
            [$md, '<STYLE crossorigin="anonymous">body { background-color: black; }</STYLE>'],
        ];
    }

    #[DataProvider('provideInvalidScriptCode')]
    public function testComputeScriptShouldFail(string $code, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        $shaComputer = new ShaComputer('sha256');
        $shaComputer->computeForScript($code);
    }

    #[DataProvider('provideInvalidStyleCode')]
    public function testComputeStyleShouldFail(string $code, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        $shaComputer = new ShaComputer('sha256');
        $shaComputer->computeForStyle($code);
    }

    public static function provideInvalidScriptCode(): array
    {
        return [
            [' <script> </script> <script> </script> ', 'Invalid script, you should use a single <script> tag.'],
            [' <script>', 'Invalid script, no <script> tag found.'],
            ['', 'Invalid script, you should use a single <script> tag.'],
            [' <style></style', 'Invalid script, you should use a single <script> tag.'],
            ['<script>alert(1)</script>trailing', 'Invalid script, no <script> tag found.'],
        ];
    }

    public static function provideInvalidStyleCode(): array
    {
        return [
            [' <style> </style> <style> </style> ', 'Invalid script, you should use a single <style> tag.'],
            [' <style>', 'Invalid script, no <style> tag found.'],
            ['', 'Invalid script, you should use a single <style> tag.'],
            [' <style></style', 'Invalid script, no <style> tag found.'],
            ['<style>body {}</style>trailing', 'Invalid script, no <style> tag found.'],
        ];
    }
}
