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

namespace Nelmio\SecurityBundle\Tests\HeaderChange;

use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HeaderChangeTest extends TestCase
{
    /**
     * @param mixed        $allowlist
     * @param list<string> $expected
     */
    #[DataProvider('provideAllowlists')]
    public function testPermission(string $feature, $allowlist, string $expectedFeature, array $expected, string $description): void
    {
        $change = HeaderChange::permission($feature, $allowlist, 'a test');

        $this->assertSame(HeaderChange::PERMISSIONS_POLICY, $change->getHeader());
        $this->assertSame($expectedFeature, $change->getFeature());
        $this->assertSame($expected, $change->getValue());
        $this->assertSame($description, $change->describe());
        $this->assertSame('a test', $change->getOrigin());
    }

    public static function provideAllowlists(): iterable
    {
        yield 'self' => ['camera', 'self', 'camera', ['self'], 'camera=(self)'];
        yield 'a list' => ['camera', ['self', 'https://meet.example.org'], 'camera', ['self', 'https://meet.example.org'], 'camera=(self "https://meet.example.org")'];
        yield 'an empty list disables the feature' => ['geolocation', [], 'geolocation', [], 'geolocation=()'];
        yield 'any origin' => ['fullscreen', '*', 'fullscreen', ['*'], 'fullscreen=(*)'];
        yield 'src' => ['autoplay', ['src'], 'autoplay', ['src'], 'autoplay=(src)'];
        yield 'an origin over HTTP' => ['camera', 'http://localhost:8080', 'camera', ['http://localhost:8080'], 'camera=("http://localhost:8080")'];
        yield 'the name of the configuration' => ['display_capture', ['self'], 'display-capture', ['self'], 'display-capture=(self)'];
    }

    /**
     * @param mixed $allowlist
     */
    #[DataProvider('provideRefusedPermissions')]
    public function testPermissionRefuses(string $feature, $allowlist, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        HeaderChange::permission($feature, $allowlist, 'a test');
    }

    public static function provideRefusedPermissions(): iterable
    {
        yield 'an unknown feature' => ['webcam', ['self'], 'Unknown Permissions-Policy feature "webcam".'];
        yield 'a feature 4.0 removed' => ['interest-cohort', [], 'Unknown Permissions-Policy feature "interest-cohort".'];
        yield 'not a list' => ['camera', ['main' => 'self'], 'The allowlist of the "camera" Permissions-Policy feature must be a string or a list of strings.'];
        yield 'neither a string nor a list' => ['camera', true, 'The allowlist of the "camera" Permissions-Policy feature must be a string or a list of strings.'];
        yield 'none' => ['camera', ['none'], '"none" is not part of an allowlist of the "camera" Permissions-Policy feature: use "*", "self", "src", or an origin starting with "http://" or "https://", without space, quote or backslash.'];
        yield 'a quoted keyword' => ['camera', ["'self'"], '"\'self\'" is not part of an allowlist'];
        yield 'a host without scheme' => ['camera', ['meet.example.org'], '"meet.example.org" is not part of an allowlist'];
        yield 'a quote' => ['camera', ['https://meet.example.org" self'], 'is not part of an allowlist'];
        yield 'a space' => ['camera', ['https://meet.example.org self'], 'is not part of an allowlist'];
        yield 'a backslash' => ['camera', ['https://meet.example.org\\'], 'is not part of an allowlist'];
        yield 'not a string' => ['camera', [1], 'integer is not part of an allowlist'];
    }

    #[DataProvider('provideFrameOptions')]
    public function testFrameOptions(string $value, string $expected): void
    {
        $change = HeaderChange::frameOptions($value, 'a test');

        $this->assertSame(HeaderChange::FRAME_OPTIONS, $change->getHeader());
        $this->assertNull($change->getFeature());
        $this->assertSame([$expected], $change->getValue());
        $this->assertSame($expected, $change->describe());
    }

    public static function provideFrameOptions(): iterable
    {
        yield ['DENY', 'DENY'];
        yield ['SAMEORIGIN', 'SAMEORIGIN'];
        yield ['ALLOW', 'ALLOW'];
        yield 'in any case' => ['sameOrigin', 'SAMEORIGIN'];
    }

    /**
     * @param mixed $value
     */
    #[DataProvider('provideRefusedFrameOptions')]
    public function testFrameOptionsRefuses($value, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        HeaderChange::frameOptions($value, 'a test');
    }

    public static function provideRefusedFrameOptions(): iterable
    {
        yield 'ALLOW-FROM' => ['ALLOW-FROM https://partner.example.org', 'Browsers ignore "ALLOW-FROM", so any site could display the page in a frame: use "ALLOW", and list the sites allowed to frame the page in the "frame-ancestors" directive of the Content Security Policy.'];
        yield 'ALLOW-FROM in lower case' => ['allow-from https://partner.example.org', 'Browsers ignore "ALLOW-FROM"'];
        yield 'an unknown value' => ['NONE', 'The X-Frame-Options header takes "DENY", "SAMEORIGIN", or "ALLOW" to send none, "NONE" given.'];
        yield 'two values' => ['DENY, SAMEORIGIN', 'The X-Frame-Options header takes "DENY", "SAMEORIGIN", or "ALLOW" to send none, "DENY, SAMEORIGIN" given.'];
        yield 'not a string' => [null, 'The X-Frame-Options header takes "DENY", "SAMEORIGIN", or "ALLOW" to send none, NULL given.'];
    }

    /**
     * @param string|list<string> $policies
     * @param list<string>        $expected
     */
    #[DataProvider('provideReferrerPolicies')]
    public function testReferrerPolicy($policies, array $expected, string $description): void
    {
        $change = HeaderChange::referrerPolicy($policies, 'a test');

        $this->assertSame(HeaderChange::REFERRER_POLICY, $change->getHeader());
        $this->assertNull($change->getFeature());
        $this->assertSame($expected, $change->getValue());
        $this->assertSame($description, $change->describe());
    }

    public static function provideReferrerPolicies(): iterable
    {
        yield 'a policy' => ['no-referrer', ['no-referrer'], 'no-referrer'];
        yield 'a list of policies' => [['no-referrer', 'strict-origin-when-cross-origin'], ['no-referrer', 'strict-origin-when-cross-origin'], 'no-referrer, strict-origin-when-cross-origin'];
    }

    /**
     * @param mixed $policies
     */
    #[DataProvider('provideRefusedReferrerPolicies')]
    public function testReferrerPolicyRefuses($policies, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        HeaderChange::referrerPolicy($policies, 'a test');
    }

    public static function provideRefusedReferrerPolicies(): iterable
    {
        yield 'an unknown policy' => ['never', 'Unknown referrer policy "never". Possible referrer policies are "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url", "".'];
        yield 'an unknown policy in a list' => [['no-referrer', 'No-Referrer'], 'Unknown referrer policy "No-Referrer".'];
        yield 'two policies in a string' => ['no-referrer, same-origin', 'Unknown referrer policy "no-referrer, same-origin".'];
        yield 'not a string' => [[1], 'Unknown referrer policy integer.'];
        yield 'an empty list' => [[], 'The Referrer-Policy header takes a policy, or a list of policies.'];
        yield 'not a list' => [['main' => 'no-referrer'], 'The Referrer-Policy header takes a policy, or a list of policies.'];
    }

    public function testTheFirstOutcomeIsKept(): void
    {
        $change = HeaderChange::frameOptions('DENY', 'a test');
        $this->assertNull($change->getOutcome());

        $change->setOutcome('Not sent on redirects.');
        $change->setOutcome(HeaderChange::APPLIED);

        $this->assertSame('Not sent on redirects.', $change->getOutcome());
    }
}
