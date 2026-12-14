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

use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGeneratorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputerInterface;
use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Nelmio\SecurityBundle\SecurityHeaders;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class SecurityHeadersTest extends TestCase
{
    public function testTheChangesAreKeptOnTheMainRequest(): void
    {
        $mainRequest = Request::create('/');
        $subRequest = Request::create('/_fragment');
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);

        $securityHeaders = new SecurityHeaders($requestStack);
        $securityHeaders->addCspSource('frame-src', 'https://www.youtube.com');
        $securityHeaders->setCspDirective('worker-src', ['self', 'blob:'], 'enforce');

        $this->assertNull(PolicyChanges::find($subRequest));
        $changes = PolicyChanges::of($mainRequest)->all();
        $this->assertCount(2, $changes);

        $this->assertSame(PolicyChange::ADD, $changes[0]->getOperation());
        $this->assertSame('frame-src', $changes[0]->getDirective());
        $this->assertSame(['https://www.youtube.com'], $changes[0]->getSources());
        $this->assertSame([PolicyChange::ENFORCE, PolicyChange::REPORT], $changes[0]->getPolicies());

        $this->assertSame(PolicyChange::SET, $changes[1]->getOperation());
        $this->assertSame("'self' blob:", $changes[1]->getValue());
        $this->assertSame([PolicyChange::ENFORCE], $changes[1]->getPolicies());
    }

    public function testTheOriginOfAChangeIsWhereTheServiceWasCalled(): void
    {
        $request = Request::create('/');
        $requestStack = new RequestStack();
        $requestStack->push($request);

        $line = __LINE__ + 1;
        (new SecurityHeaders($requestStack))->addCspSource('img-src', 'https://img.example.org');

        $this->assertSame(\sprintf('SecurityHeaders::addCspSource() in %s:%d', __FILE__, $line), PolicyChanges::of($request)->all()[0]->getOrigin());
    }

    public function testWithoutRequestTheChangesDoNothing(): void
    {
        $securityHeaders = new SecurityHeaders(new RequestStack());
        $securityHeaders->addCspSource('img-src', 'https://img.example.org');
        $securityHeaders->setCspDirective('upgrade-insecure-requests', true);
        $securityHeaders->setPermission('camera', 'self');
        $securityHeaders->setFrameOptions('SAMEORIGIN');
        $securityHeaders->setReferrerPolicy('no-referrer');

        $this->addToAssertionCount(1);
    }

    public function testTheHeaderChangesAreKeptOnTheMainRequest(): void
    {
        $mainRequest = Request::create('/');
        $subRequest = Request::create('/_fragment');
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);
        $securityHeaders = new SecurityHeaders($requestStack);

        $line = __LINE__ + 1;
        $securityHeaders->setPermission('camera', ['self', 'https://meet.example.org']);
        $securityHeaders->setFrameOptions('sameorigin');
        $securityHeaders->setReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin']);

        $this->assertNull(HeaderChanges::find($subRequest));
        $changes = HeaderChanges::of($mainRequest)->all();
        $this->assertCount(3, $changes);
        $this->assertSame([HeaderChange::PERMISSIONS_POLICY, 'camera', ['self', 'https://meet.example.org']], [$changes[0]->getHeader(), $changes[0]->getFeature(), $changes[0]->getValue()]);
        $this->assertSame(\sprintf('SecurityHeaders::setPermission() in %s:%d', __FILE__, $line), $changes[0]->getOrigin());
        $this->assertSame([HeaderChange::FRAME_OPTIONS, ['SAMEORIGIN']], [$changes[1]->getHeader(), $changes[1]->getValue()]);
        $this->assertSame(\sprintf('SecurityHeaders::setFrameOptions() in %s:%d', __FILE__, $line + 1), $changes[1]->getOrigin());
        $this->assertSame([HeaderChange::REFERRER_POLICY, ['no-referrer', 'strict-origin-when-cross-origin']], [$changes[2]->getHeader(), $changes[2]->getValue()]);
        $this->assertSame(\sprintf('SecurityHeaders::setReferrerPolicy() in %s:%d', __FILE__, $line + 2), $changes[2]->getOrigin());
        $this->assertNull(PolicyChanges::find($mainRequest));
    }

    public function testWithoutRequestAnInvalidChangeIsRefusedAsWell(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('it allows any host');

        (new SecurityHeaders(new RequestStack()))->addCspSource('img-src', '*');
    }

    public function testAChangeMadeOnceThePolicyIsBuiltIsRefused(): void
    {
        $request = Request::create('/');
        $requestStack = new RequestStack();
        $requestStack->push($request);
        PolicyChanges::of($request)->seal();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains('The Content Security Policy of the response is already built: the change made by SecurityHeaders::addCspSource() in '.__FILE__);

        (new SecurityHeaders($requestStack))->addCspSource('img-src', 'https://img.example.org');
    }

    public function testTheNonceComesFromTheListener(): void
    {
        $nonceGenerator = $this->createStub(NonceGeneratorInterface::class);
        $nonceGenerator->method('generate')->willReturnOnConsecutiveCalls('c2NyaXB0bm9uY2V2YWx1ZQ==', 'c3R5bGVub25jZXZhbHVlcw==');
        $listener = $this->createListener($nonceGenerator);

        $securityHeaders = new SecurityHeaders(new RequestStack(), $listener);

        $this->assertSame('c2NyaXB0bm9uY2V2YWx1ZQ==', $securityHeaders->getCspNonce('script'));
        $this->assertSame('c3R5bGVub25jZXZhbHVlcw==', $securityHeaders->getCspNonce('style'));
        $this->assertSame($listener->getNonce('script'), $securityHeaders->getCspNonce('script'));
    }

    public function testWithoutPolicyTheNonceIsARandomValue(): void
    {
        $securityHeaders = new SecurityHeaders(new RequestStack());

        $nonce = $securityHeaders->getCspNonce('script');
        $this->assertMatchesRegularExpression('#^[A-Za-z0-9+/]{22}==$#D', $nonce);
        $this->assertNotSame($nonce, $securityHeaders->getCspNonce('style'));
    }

    #[DataProvider('provideListeners')]
    public function testAnInvalidNonceUsageIsRefused(bool $withListener): void
    {
        $listener = $withListener ? $this->createListener($this->createStub(NonceGeneratorInterface::class)) : null;

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('Invalid usage provided');

        (new SecurityHeaders(new RequestStack(), $listener))->getCspNonce('scripts');
    }

    public static function provideListeners(): iterable
    {
        yield 'with a policy' => [true];
        yield 'without policy' => [false];
    }

    private function createListener(NonceGeneratorInterface $nonceGenerator): ContentSecurityPolicyListener
    {
        $builder = ConfigurationDirectiveSetBuilder::create([], 'enforce');

        return new ContentSecurityPolicyListener($builder, $builder, $nonceGenerator, $this->createStub(ShaComputerInterface::class));
    }
}
