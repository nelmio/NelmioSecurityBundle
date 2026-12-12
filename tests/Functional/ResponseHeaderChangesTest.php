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

use Nelmio\SecurityBundle\Tests\App\Controller\HeaderAttributesAction;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Kernel;

/**
 * The changes a page makes to its Permissions-Policy, X-Frame-Options and Referrer-Policy headers.
 */
final class ResponseHeaderChangesTest extends WebTestCase
{
    public function testControllerAttributesChangeTheHeaders(): void
    {
        $client = static::createClient();

        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        if (!method_exists(ControllerEvent::class, 'getAttributes')) {
            $client->catchExceptions(false);

            // The attribute of the class is found first
            $this->expectException(\LogicException::class);
            $this->expectExceptionMessage(\sprintf('The #[ReferrerPolicy] attribute on %s::__invoke() needs Symfony 6.2 or later, which reads the attributes of controllers: this application runs Symfony %s.', HeaderAttributesAction::class, Kernel::VERSION));
        }

        $client->request('GET', '/header/changes/attribute');

        $this->assertResponseIsSuccessful();
        // The other features keep their configured allowlist
        self::assertResponseHeaderSame('permissions-policy', 'camera=(self), microphone=(self "https://meet.example.org"), geolocation=(*), fullscreen=(self "https://trusted-domain.com"), usb=()');
        // No clickjacking.paths rule applies to this path
        self::assertResponseHeaderSame('x-frame-options', 'SAMEORIGIN');
        self::assertResponseHeaderSame('referrer-policy', 'no-referrer');
    }

    public function testAControllerChangesTheHeadersThroughTheService(): void
    {
        $client = static::createClient();

        $client->request('GET', '/clickjacking/deny/header-changes');

        $this->assertResponseIsSuccessful();
        self::assertResponseHeaderSame('permissions-policy', 'camera=(), microphone=(self), geolocation=(), fullscreen=(self "https://trusted-domain.com"), usb=()');
        // The DENY rule of the path is replaced
        self::assertResponseNotHasHeader('x-frame-options');
        self::assertResponseHeaderSame('referrer-policy', 'same-origin');
    }

    public function testTheChangesOfAPageStayWithItsResponse(): void
    {
        $client = static::createClient();
        $client->disableReboot();

        $client->request('GET', '/clickjacking/deny/header-changes');
        $client->request('GET', '/clickjacking/deny');

        self::assertResponseHeaderSame('permissions-policy', 'camera=(), microphone=(self), geolocation=(*), fullscreen=(self "https://trusted-domain.com"), usb=()');
        self::assertResponseHeaderSame('x-frame-options', 'DENY');
        self::assertResponseHeaderSame('referrer-policy', 'no-referrer, strict-origin-when-cross-origin');
    }
}
