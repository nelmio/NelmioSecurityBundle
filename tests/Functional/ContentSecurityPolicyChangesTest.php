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

namespace Nelmio\SecurityBundle\Tests\Functional;

use Nelmio\SecurityBundle\SecurityHeaders;
use Nelmio\SecurityBundle\Tests\App\Controller\ContentSecurityPolicyAttributeAction;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Kernel;

/**
 * The changes a page makes to the Content Security Policy of its response.
 */
final class ContentSecurityPolicyChangesTest extends WebTestCase
{
    private const ENFORCED_POLICY = "default-src 'self'; frame-src https://www.youtube.com; img-src 'self' facebook.com flickr.com; script-src 'self' 'unsafe-inline'; report-uri /nelmio/csp/report";
    private const REPORTED_POLICY = "script-src 'self'; report-uri /nelmio/csp/report";

    public function testAControllerAttributeChangesThePolicy(): void
    {
        $client = static::createClient();

        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        if (!method_exists(ControllerEvent::class, 'getAttributes')) {
            $client->catchExceptions(false);

            $this->expectException(\LogicException::class);
            $this->expectExceptionMessage(\sprintf('The #[ContentSecurityPolicy] attribute on %s::__invoke() needs Symfony 6.2 or later, which reads the attributes of controllers: this application runs Symfony %s.', ContentSecurityPolicyAttributeAction::class, Kernel::VERSION));
        }

        $client->request('GET', '/csp/changes/attribute');

        $this->assertResponseIsSuccessful();
        self::assertResponseHeaderSame('content-security-policy', "default-src 'self'; frame-src https://www.youtube.com https://player.vimeo.com; img-src 'self' facebook.com flickr.com; script-src 'self' 'unsafe-inline'; report-uri /nelmio/csp/report");
        // Without frame-src nor default-src, the report-only policy allows any frame already
        self::assertResponseHeaderSame('content-security-policy-report-only', self::REPORTED_POLICY);
    }

    public function testAControllerChangesThePolicyThroughTheService(): void
    {
        $client = static::createClient();

        $client->request('GET', '/csp/changes/service');

        $this->assertResponseIsSuccessful();
        $enforced = (string) $client->getResponse()->headers->get('content-security-policy');
        $this->assertStringContainsString("img-src 'self' facebook.com flickr.com https://img.example.org;", $enforced);
        $this->assertStringContainsString('upgrade-insecure-requests', $enforced);
        $this->assertMatchesRegularExpression("/script-src 'self' 'unsafe-inline' 'nonce-[^']+';/", $enforced);
        $reported = (string) $client->getResponse()->headers->get('content-security-policy-report-only');
        $this->assertStringNotContainsString('img-src', $reported);
        $this->assertStringContainsString('upgrade-insecure-requests', $reported);
    }

    public function testATemplateChangesThePolicy(): void
    {
        $client = static::createClient();

        $client->request('GET', '/csp/changes/template');

        $this->assertResponseIsSuccessful();
        self::assertResponseHeaderSame('content-security-policy', "default-src 'self'; frame-src https://www.youtube.com https://player.vimeo.com; img-src 'self' facebook.com flickr.com; script-src 'self' 'unsafe-inline'; report-uri /nelmio/csp/report");
    }

    public function testTheChangesOfAPageStayWithItsResponse(): void
    {
        $client = static::createClient();
        $client->disableReboot();

        $client->request('GET', '/csp/changes/template');
        $client->request('GET', '/');

        self::assertResponseHeaderSame('content-security-policy', self::ENFORCED_POLICY);
    }

    public function testTheServiceIsAvailable(): void
    {
        self::bootKernel();

        $this->assertInstanceOf(SecurityHeaders::class, self::getContainer()->get(SecurityHeaders::class));
    }
}
