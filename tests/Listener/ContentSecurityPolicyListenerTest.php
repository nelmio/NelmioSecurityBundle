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

namespace Nelmio\SecurityBundle\Tests\Listener;

use Nelmio\SecurityBundle\ContentSecurityPolicy\ConfigurationDirectiveSetBuilder;
use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSetBuilderInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGenerator;
use Nelmio\SecurityBundle\ContentSecurityPolicy\NonceGeneratorInterface;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\ContentSecurityPolicy\ShaComputerInterface;
use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DumpDataCollector;
use Symfony\Component\HttpKernel\HttpKernelInterface;

class ContentSecurityPolicyListenerTest extends ListenerTestCase
{
    /**
     * Nonces of 128 bits, as a page sends them back in the request headers.
     */
    private const SCRIPT_NONCE = 'MDEyMzQ1Njc4OWFiY2RlZg==';
    private const STYLE_NONCE = 'ZmVkY2JhOTg3NjU0MzIxMA==';
    private const SHARED_NONCE_DEPRECATION = 'Since nelmio/security-bundle 3.10.0: Giving scripts and styles the same CSP nonce is deprecated: they get distinct nonces in 4.0. Put csp_nonce(\'script\') on scripts and csp_nonce(\'style\') on styles only, then set the "nelmio_security.csp.nonce.shared" option to false.';

    /**
     * @var Stub&HttpKernelInterface
     */
    private $kernel;

    /**
     * @var Stub&NonceGeneratorInterface
     */
    private $nonceGenerator;

    /**
     * @var MockObject&ShaComputerInterface
     */
    private $shaComputer;

    protected function setUp(): void
    {
        $this->kernel = $this->createStub(HttpKernelInterface::class);
        $this->nonceGenerator = $this->createStub(NonceGeneratorInterface::class);

        $this->shaComputer = $this->createMock(ShaComputerInterface::class);
        $this->shaComputer
            ->method('computeForScript')
            ->willReturn('sha-script');
        $this->shaComputer
            ->method('computeForStyle')
            ->willReturn('sha-style');
    }

    public function testInvalidArgumentException(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid usage provided');

        $listener->getNonce('prout');
    }

    public function testDefault(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $response = $this->callListener($listener, '/', true);

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testDropsThePolicyWhenSomethingWasDumped(): void
    {
        $listener = $this->buildListenerWithDumpDataCollector(1);
        $response = $this->callListener($listener, '/', true);

        $this->assertFalse($response->headers->has('Content-Security-Policy'));
        $this->assertFalse($response->headers->has('X-Content-Security-Policy'));
    }

    public function testKeepsThePolicyWhenNothingWasDumped(): void
    {
        $listener = $this->buildListenerWithDumpDataCollector(0);
        $response = $this->callListener($listener, '/', true);

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testDefaultWithSignatures(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $response = $this->callListener($listener, '/', true, 'text/html', ['signatures' => ['script-src' => ['sha-1']]]);

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'sha-1'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testEvenWithUnsafeInlineItAppliesSignature(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'", 'script-src' => "'self' 'unsafe-inline'"]);
        $response = $this->callListener($listener, '/', true, 'text/html', ['signatures' => ['script-src' => ['sha-1']]]);

        $this->assertSame(
            "default-src default.example.org 'self'; script-src 'self' 'unsafe-inline' 'sha-1'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testDefaultWithSignaturesAndNonce(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('12345');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $response = $this->callListener($listener, '/', true, 'text/html', ['signatures' => ['script-src' => ['sha-1']]], 3);

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'sha-1' 'nonce-12345'; style-src default.example.org 'self' 'unsafe-inline' 'nonce-12345'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testNonceAndSignaturesAreRepeatedOnElemDirectives(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('12345');

        $listener = $this->buildSimpleListener([
            'default-src' => "'self'",
            'script-src' => "'self'",
            'script-src-elem' => "'self' cdn.example.org",
            'script-src-attr' => "'none'",
            'style-src-elem' => "'self' fonts.example.org",
        ]);
        $response = $this->callListener($listener, '/', true, 'text/html', ['scripts' => ['<script></script>'], 'styles' => ['<style></style>']], 3);

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'sha-script' 'nonce-12345'; script-src-elem 'self' cdn.example.org 'unsafe-inline' 'sha-script' 'nonce-12345'; script-src-attr 'none'; style-src-elem 'self' fonts.example.org 'unsafe-inline' 'sha-style' 'nonce-12345'; style-src 'self' 'unsafe-inline' 'sha-style' 'nonce-12345'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testDefaultWithAddScript(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('12345');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $response = $this->callListener($listener, '/', true, 'text/html', ['scripts' => ['<script></script>'], 'styles' => ['<style></style>']], 3);

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'sha-script' 'nonce-12345'; style-src default.example.org 'self' 'unsafe-inline' 'sha-style' 'nonce-12345'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testANonceOfARequestWithoutResponseIsNotSentWithTheNextRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        // a first request asks for nonces, then fails before its response reaches the listener
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $this->assertSame('first', $listener->getNonce('script'));
        $this->assertSame('second', $listener->getNonce('style'));

        $response = $this->callListener($listener, '/', true);

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testANonceOfARequestWithoutResponseIsNotReusedByTheNextRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second', 'third');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $this->assertSame('first', $listener->getNonce('script'));

        $response = $this->callListener($listener, '/', true, 'text/html', [], 1);

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'nonce-second'; style-src default.example.org 'self' 'unsafe-inline' 'nonce-third'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testResetForgetsNoncesAndSignatures(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second', 'third');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $listener->getNonce('script');
        $listener->getNonce('style');
        $listener->addScript('<script></script>');

        $listener->reset();

        $response = new Response();
        $response->headers->set('Content-Type', 'text/html');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
        $this->assertSame('third', $listener->getNonce('script'));
    }

    /**
     * @dataProvider provideResponsesEndingARequest
     */
    public function testTheNoncesAndSignaturesOfARequestAreForgottenOnceItsResponseIsSent(Response $firstResponse): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second', 'third', 'fourth');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $listener->getNonce('script');
        $listener->getNonce('style');
        $listener->addScript('<script></script>');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $firstResponse));

        // a listener with a higher priority answers the next request before this listener sees it
        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public static function provideResponsesEndingARequest(): iterable
    {
        yield 'a page' => [new Response('', 200, ['Content-Type' => 'text/html'])];
        yield 'a redirect' => [new RedirectResponse('/elsewhere')];
    }

    /**
     * @group legacy
     *
     * @dataProvider provideSignaturesThatLeaveTheirQuotes
     */
    public function testAddingASignatureThatLeavesItsQuotesIsDeprecated(string $signature): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "'none'", 'script-src' => "'self'"]);
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $deprecations = $this->collectDeprecations(static function () use ($listener, $signature): void {
            $listener->addSha('script-src', $signature);
        });

        $this->assertSame(
            ['Since nelmio/security-bundle 3.10.0: Passing a signature that holds anything but letters, digits, "+", "/", "=", "-" and "_" to "Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener::addSha()" is deprecated and will throw an exception in 4.0: the signature is sent between quotes, and what follows a quote is read as another source or directive.'],
            $deprecations
        );

        // up to 3.10, the signature is still sent as it is
        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertStringContainsString("'".$signature."'", (string) $response->headers->get('Content-Security-Policy'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideSignaturesThatLeaveTheirQuotes(): iterable
    {
        yield 'another directive' => ["sha256-x'; script-src-elem * 'unsafe-inline"];
        yield 'another source' => ["sha256-x' https://example.org 'sha256-y"];
        yield 'a quote' => ["sha256-x'"];
        yield 'a space' => ['sha256-x y'];
        yield 'a directive separator' => ['sha256-x;y'];
        yield 'a policy separator' => ['sha256-x,y'];
        yield 'a tab' => ["sha256-x\ty"];
        yield 'nothing' => [''];
    }

    /**
     * @group legacy
     */
    public function testAddingASignatureWithALineBreakIsDeprecated(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "'none'", 'script-src' => "'self'"]);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $deprecations = $this->collectDeprecations(static function () use ($listener): void {
            $listener->addSha('script-src', "sha256-x\n");
        });

        $this->assertCount(1, $deprecations);
    }

    /**
     * @group legacy
     */
    public function testAddingASignatureOutsideOfARequestIsCheckedAsWell(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "'none'"]);

        $deprecations = $this->collectDeprecations(static function () use ($listener): void {
            $listener->addSha('script-src', "sha256-x'; script-src *");
        });

        $this->assertCount(1, $deprecations);
    }

    /**
     * @dataProvider provideRegularSignatures
     */
    public function testAddingARegularSignatureIsNotDeprecated(string $signature): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "'none'", 'script-src' => "'self'"]);
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $deprecations = $this->collectDeprecations(static function () use ($listener, $signature): void {
            $listener->addSha('script-src', $signature);
        });

        $this->assertSame([], $deprecations);

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            "default-src 'none'; script-src 'self' 'unsafe-inline' '".$signature."'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRegularSignatures(): iterable
    {
        yield 'sha256' => ['sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='];
        yield 'sha384' => ['sha384-OLBgp1GsljhM2TJ+sbHjaiH9txEUvgdDTAzHv2P24donTt6/529l+9Ua0vFImLlb'];
        yield 'sha512 with padding' => ['sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=='];
        yield 'base64url' => ['sha256-47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'];
        yield 'the value of a custom hash computer' => ['sha-script'];
    }

    public function testScriptsStylesAndSignaturesAddedOutsideOfARequestAreIgnored(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        // e.g. a worker rendering a template between two requests
        $listener->addSha('script-src', 'sha256-outside');
        $listener->addScript('<script></script>');
        $listener->addStyle('<style></style>');

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    /**
     * @dataProvider provideRequestMatcherResults
     */
    public function testARequestMatcherAloneDecidesWhichResponsesGetThePolicy(bool $matches, ?string $expected): void
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives(['default-src' => "'self'"]);

        $requestMatcher = $this->createMock(RequestMatcherInterface::class);
        $requestMatcher->expects($this->once())
            ->method('matches')
            ->willReturn($matches);

        // neither the host nor the content type of the response is allowed: the request matcher replaces both checks
        $listener = new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock($directiveSet),
            $this->nonceGenerator,
            $this->shaComputer,
            false,
            ['other.example.org'],
            ['application/json'],
            $requestMatcher,
            null,
            null,
            null,
            false
        );

        $response = $this->callListener($listener, '/', true, 'text/html');

        $this->assertSame($expected, $response->headers->get('Content-Security-Policy'));
    }

    public static function provideRequestMatcherResults(): iterable
    {
        yield 'matching request' => [true, "default-src 'self'"];
        yield 'other request' => [false, null];
    }

    public function testASubRequestKeepsTheNonceOfTheMainRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $this->assertSame('first', $listener->getNonce('script'));

        // a sub-request, such as a rendered fragment
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/fragment'), false));
        $this->assertSame('first', $listener->getNonce('script'));
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/fragment'), false, new Response()));

        $response = new Response();
        $response->headers->set('Content-Type', 'text/html');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'nonce-first'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testScriptsAndStylesGetDistinctNonces(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $this->assertSame('first', $listener->getNonce('script'));
        $this->assertSame('second', $listener->getNonce('style'));
    }

    public function testScriptsAndStylesGetDistinctNoncesFromTheDefaultGenerator(): void
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives(['default-src' => "'self'"]);
        $listener = new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock($directiveSet),
            new NonceGenerator(16),
            $this->shaComputer,
            true,
            [],
            [],
            null,
            null,
            null,
            null,
            false
        );
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $this->assertNotSame($listener->getNonce('script'), $listener->getNonce('style'));
    }

    /**
     * @group legacy
     */
    public function testScriptsAndStylesShareANonceByDefault(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildListenerWithDefaultNonces(['default-src' => "default.example.org 'self'"]);
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $this->assertSame('first', $listener->getNonce('script'));
        $deprecations = $this->collectDeprecations(static function () use ($listener): void {
            self::assertSame('first', $listener->getNonce('style'));
            self::assertSame('first', $listener->getNonce('script'));
            self::assertSame('first', $listener->getNonce('style'));
        });

        // once per response, when the second usage asks for the nonce
        $this->assertSame([self::SHARED_NONCE_DEPRECATION], $deprecations);

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'nonce-first'; style-src default.example.org 'self' 'unsafe-inline' 'nonce-first'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    /**
     * @dataProvider provideNonceUsages
     */
    public function testASharedNonceIsNotDeprecatedWhenOnlyOneUsageAsksForIt(string $usage): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildListenerWithDefaultNonces(['default-src' => "default.example.org 'self'"]);
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $deprecations = $this->collectDeprecations(static function () use ($listener, $usage): void {
            self::assertSame('first', $listener->getNonce($usage));
            self::assertSame('first', $listener->getNonce($usage));
        });

        $this->assertSame([], $deprecations);

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            \sprintf("default-src default.example.org 'self'; %s-src default.example.org 'self' 'unsafe-inline' 'nonce-first'", $usage),
            $response->headers->get('Content-Security-Policy')
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNonceUsages(): iterable
    {
        yield 'script' => ['script'];
        yield 'style' => ['style'];
    }

    public function testDistinctNoncesAreNotDeprecated(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $deprecations = $this->collectDeprecations(static function () use ($listener): void {
            self::assertSame('first', $listener->getNonce('script'));
            self::assertSame('second', $listener->getNonce('style'));
        });

        $this->assertSame([], $deprecations);
    }

    /**
     * @dataProvider provideNonceRequestHeaders
     */
    public function testASharedNonceCannotBeReadFromTheRequestHeaders(?string $scriptHeader, ?string $styleHeader): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The nonces sent back in request headers need distinct nonces for scripts and styles: the nonce cannot be shared.');

        new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->nonceGenerator,
            $this->shaComputer,
            true,
            [],
            [],
            null,
            null,
            $scriptHeader,
            $styleHeader,
            true
        );
    }

    /**
     * @return iterable<string, array{string|null, string|null}>
     */
    public static function provideNonceRequestHeaders(): iterable
    {
        yield 'script header' => ['X-CSP-Script-Nonce', null];
        yield 'style header' => [null, 'X-CSP-Style-Nonce'];
        yield 'both headers' => ['X-CSP-Script-Nonce', 'X-CSP-Style-Nonce'];
    }

    public function testEachUsageKeepsItsNonceForTheWholeRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second', 'third');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        // the first usage asked for gets the first nonce, whichever it is
        $this->assertSame('first', $listener->getNonce('style'));
        $this->assertSame('second', $listener->getNonce('script'));
        $this->assertSame('first', $listener->getNonce('style'));
        $this->assertSame('second', $listener->getNonce('script'));
    }

    public function testEachDirectiveGetsTheNonceOfItsUsage(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('script-nonce', 'style-nonce');

        $listener = $this->buildSimpleListener([
            'default-src' => "'self'",
            'script-src' => "'self'",
            'script-src-elem' => "'self' cdn.example.org",
            'script-src-attr' => "'none'",
            'style-src-elem' => "'self' fonts.example.org",
        ]);
        $response = $this->callListener($listener, '/', true, 'text/html', [], 1);

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-script-nonce'; script-src-elem 'self' cdn.example.org 'unsafe-inline' 'nonce-script-nonce'; script-src-attr 'none'; style-src-elem 'self' fonts.example.org 'unsafe-inline' 'nonce-style-nonce'; style-src 'self' 'unsafe-inline' 'nonce-style-nonce'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testOnlyTheUsageAskedForGetsANonce(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));
        $this->assertSame('first', $listener->getNonce('style'));

        $response = new Response();
        $response->headers->set('Content-Type', 'text/html');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'; style-src default.example.org 'self' 'unsafe-inline' 'nonce-first'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testASubRequestKeepsBothNoncesOfTheMainRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second', 'third', 'fourth');

        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));
        $this->assertSame('first', $listener->getNonce('script'));
        $this->assertSame('second', $listener->getNonce('style'));

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/fragment'), false));
        $this->assertSame('first', $listener->getNonce('script'));
        $this->assertSame('second', $listener->getNonce('style'));
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/fragment'), false, new Response()));

        $response = new Response();
        $response->headers->set('Content-Type', 'text/html');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, Request::create('/'), true, $response));

        $this->assertSame(
            "default-src default.example.org 'self'; script-src default.example.org 'self' 'unsafe-inline' 'nonce-first'; style-src default.example.org 'self' 'unsafe-inline' 'nonce-second'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testAnInvalidUsageDoesNotGenerateANonce(): void
    {
        $nonceGenerator = $this->createMock(NonceGeneratorInterface::class);
        $nonceGenerator->expects($this->never())->method('generate');

        $listener = new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $nonceGenerator,
            $this->shaComputer
        );
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid usage provided');

        $listener->getNonce('scripts');
    }

    public function testWithContentTypeRestriction(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], false, true, ['text/html']);
        $response = $this->callListener($listener, '/', true, 'application/json');

        $this->assertNull($response->headers->get('Content-Security-Policy'));
    }

    public function testWithContentTypeRestrictionMatchingTheResponse(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], false, true, ['text/html']);
        $response = $this->callListener($listener, '/', true, 'text/html; charset=UTF-8');

        $this->assertSame("default-src default.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testWithHostRestriction(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], false, true, [], ['example.org']);
        $response = $this->callListener($listener, 'https://other.example.org/', true);

        $this->assertNull($response->headers->get('Content-Security-Policy'));
    }

    public function testWithHostRestrictionMatchingTheRequest(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], false, true, [], ['example.org']);
        $response = $this->callListener($listener, 'https://example.org/', true);

        $this->assertSame("default-src default.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testWithRedirection(): void
    {
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], false, true, ['text/html']);
        $response = new RedirectResponse('/redirect');
        $event = $this->createResponseEventWithKernel(
            $this->kernel,
            Request::create('/'),
            true,
            $response
        );
        $listener->onKernelResponse($event);

        $this->assertNull($response->headers->get('Content-Security-Policy'));
    }

    public function testScript(): void
    {
        $script = "script.example.org 'self' 'unsafe-eval' 'strict-dynamic' 'unsafe-inline'";

        $listener = $this->buildSimpleListener(['script-src' => $script]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame(
            "script-src script.example.org 'self' 'unsafe-eval' 'strict-dynamic' 'unsafe-inline'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testObject(): void
    {
        $object = "object.example.org 'self'";

        $listener = $this->buildSimpleListener(['object-src' => $object]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("object-src object.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testStyle(): void
    {
        $style = "style.example.org 'self'";

        $listener = $this->buildSimpleListener(['style-src' => $style]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("style-src style.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testImg(): void
    {
        $img = "img.example.org 'self'";

        $listener = $this->buildSimpleListener(['img-src' => $img]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("img-src img.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testMedia(): void
    {
        $media = "media.example.org 'self'";

        $listener = $this->buildSimpleListener(['media-src' => $media]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("media-src media.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testFrame(): void
    {
        $frame = "frame.example.org 'self'";

        $listener = $this->buildSimpleListener(['frame-src' => $frame]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("frame-src frame.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testFont(): void
    {
        $font = "font.example.org 'self'";

        $listener = $this->buildSimpleListener(['font-src' => $font]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame("font-src font.example.org 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function testConnect(): void
    {
        $connect = "connect.example.org 'self'";

        $listener = $this->buildSimpleListener(['connect-src' => $connect]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame(
            "connect-src connect.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testReportUri(): void
    {
        $reportUri = 'http://example.org/CSPReport';

        $listener = $this->buildSimpleListener(['report-uri' => $reportUri]);
        $response = $this->callListener($listener, '/', true);
        $this->assertSame(
            'report-uri http://example.org/CSPReport',
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testEmpty(): void
    {
        $listener = $this->buildSimpleListener([]);
        $response = $this->callListener($listener, '/', true);
        $this->assertNull($response->headers->get('Content-Security-Policy'));
    }

    public function testAll(): void
    {
        $reportUri = 'http://example.org/CSPReport';

        $listener = $this->buildSimpleListener([
            'default-src' => "example.org 'self'",
            'script-src' => "script.example.org 'self'",
            'object-src' => "object.example.org 'self'",
            'style-src' => "style.example.org 'self'",
            'img-src' => "img.example.org 'self'",
            'media-src' => "media.example.org 'self'",
            'frame-src' => "frame.example.org 'self'",
            'font-src' => "font.example.org 'self'",
            'connect-src' => "connect.example.org 'self'",
            'report-uri' => $reportUri,
            'base-uri' => "base-uri.example.org 'self'",
            'child-src' => "child-src.example.org 'self'",
            'form-action' => "form-action.example.org 'self'",
            'frame-ancestors' => "frame-ancestors.example.org 'self'",
            'upgrade-insecure-requests' => true,
        ]);
        $response = $this->callListener($listener, '/', true);

        $header = $response->headers->get('Content-Security-Policy');

        $this->assertIsString($header);
        $this->assertStringContainsString("default-src example.org 'self'", $header, 'Header should contain default-src');
        $this->assertStringContainsString("script-src script.example.org 'self'", $header, 'Header should contain script-src');
        $this->assertStringContainsString("object-src object.example.org 'self'", $header, 'Header should contain object-src');
        $this->assertStringContainsString("style-src style.example.org 'self'", $header, 'Header should contain style-src');
        $this->assertStringContainsString("img-src img.example.org 'self'", $header, 'Header should contain img-src');
        $this->assertStringContainsString("media-src media.example.org 'self'", $header, 'Header should contain media-src');
        $this->assertStringContainsString("frame-src frame.example.org 'self'", $header, 'Header should contain frame-src');
        $this->assertStringContainsString("font-src font.example.org 'self'", $header, 'Header should contain font-src');
        $this->assertStringContainsString("connect-src connect.example.org 'self'", $header, 'Header should contain connect-src');
        $this->assertStringContainsString('report-uri http://example.org/CSPReport', $header, 'Header should contain report-uri');
        $this->assertStringContainsString("base-uri base-uri.example.org 'self'", $header, 'Header should contain base-uri');
        $this->assertStringContainsString("child-src child-src.example.org 'self'", $header, 'Header should contain child-src');
        $this->assertStringContainsString("form-action form-action.example.org 'self'", $header, 'Header should contain form-action');
        $this->assertStringContainsString("frame-ancestors frame-ancestors.example.org 'self'", $header, 'Header should contain frame-ancestors');
        $this->assertStringContainsString('upgrade-insecure-requests', $header, 'Header should contain upgrade-insecure-requests');
    }

    public function testDelimiter(): void
    {
        $spec = 'example.org';
        $listener = $this->buildSimpleListener([
            'default-src' => "default.example.org 'self'",
            'script-src' => "script.example.org 'self'",
            'object-src' => "object.example.org 'self'",
            'style-src' => "style.example.org 'self'",
            'img-src' => "img.example.org 'self'",
            'media-src' => "media.example.org 'self'",
            'frame-src' => "frame.example.org 'self'",
            'font-src' => "font.example.org 'self'",
            'connect-src' => "connect.example.org 'self'",
        ]);
        $response = $this->callListener($listener, '/', true);

        $header = $response->headers->get('Content-Security-Policy');

        $this->assertSame(
            "default-src default.example.org 'self'; script-src script.example.org 'self'; ".
            "object-src object.example.org 'self'; style-src style.example.org 'self'; ".
            "img-src img.example.org 'self'; media-src media.example.org 'self'; ".
            "frame-src frame.example.org 'self'; font-src font.example.org 'self'; ".
            "connect-src connect.example.org 'self'",
            $header,
            'The header should contain all directives separated by a semicolon'
        );
    }

    public function testAvoidDuplicates(): void
    {
        $spec = 'example.org';
        $listener = $this->buildSimpleListener([
            'default-src' => $spec,
            'script-src' => $spec,
            'object-src' => $spec,
            'style-src' => $spec,
            'img-src' => $spec,
            'media-src' => $spec,
            'frame-src' => $spec,
            'font-src' => $spec,
            'connect-src' => $spec,
        ]);
        $response = $this->callListener($listener, '/', true);

        $header = $response->headers->get('Content-Security-Policy');

        $this->assertSame(
            'default-src example.org',
            $header,
            'Response should contain only the default as the others are equivalent'
        );
    }

    public function testVendorPrefixes(): void
    {
        $spec = 'example.org';
        $listener = $this->buildSimpleListener([
            'default-src' => $spec,
            'script-src' => $spec,
            'object-src' => $spec,
            'style-src' => $spec,
            'img-src' => $spec,
            'media-src' => $spec,
            'frame-src' => $spec,
            'font-src' => $spec,
            'connect-src' => $spec,
        ]);
        $response = $this->callListener($listener, '/', true);

        $this->assertSame(
            $response->headers->get('Content-Security-Policy'),
            $response->headers->get('X-Content-Security-Policy'),
            'Response should contain non-standard X-Content-Security-Policy header'
        );
    }

    public function testReportOnly(): void
    {
        $spec = 'example.org';
        $listener = $this->buildSimpleListener([
            'default-src' => $spec,
            'script-src' => $spec,
            'object-src' => $spec,
            'style-src' => $spec,
            'img-src' => $spec,
            'media-src' => $spec,
            'frame-src' => $spec,
            'font-src' => $spec,
            'connect-src' => $spec,
        ], true);
        $response = $this->callListener($listener, '/', true);

        $this->assertNull($response->headers->get('Content-Security-Policy'));
        $this->assertNotNull($response->headers->get('Content-Security-Policy-Report-Only'));
    }

    public function testNoCompatHeaders(): void
    {
        $spec = 'example.org';
        $listener = $this->buildSimpleListener([
            'default-src' => $spec,
            'script-src' => $spec,
            'object-src' => $spec,
            'style-src' => $spec,
            'img-src' => $spec,
            'media-src' => $spec,
            'frame-src' => $spec,
            'font-src' => $spec,
            'connect-src' => $spec,
        ], false, false);
        $response = $this->callListener($listener, '/', true);

        $this->assertNull($response->headers->get('X-Content-Security-Policy'));
        $this->assertNotNull($response->headers->get('Content-Security-Policy'));
    }

    public function testDirectiveSetUnset(): void
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives(['default-src' => 'foo']);
        $this->assertSame('default-src foo', $directiveSet->buildHeaderValue(new Request()));
        $directiveSet->setDirective('default-src', '');
        $this->assertSame('', $directiveSet->buildHeaderValue(new Request()));
    }

    public function testHeadersAreNotOverwrittenIfPresent(): void
    {
        // enforced listener does not overwrite header if present
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"]);
        $response = $this->callListener($listener, '/', true, 'text/html', [], 0, ['Content-Security-Policy' => "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='"]);
        $this->assertSame(
            "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='",
            $response->headers->get('Content-Security-Policy')
        );

        // enforced listener adds the enforced header if only report-only one is present
        $response = $this->callListener($listener, '/', true, 'text/html', [], 0, ['Content-Security-Policy-Report-Only' => "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='"]);
        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy')
        );
        $this->assertSame(
            "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='",
            $response->headers->get('Content-Security-Policy-Report-Only')
        );

        // report only does not overwrite report-only header if present
        $listener = $this->buildSimpleListener(['default-src' => "default.example.org 'self'"], true);
        $response = $this->callListener($listener, '/', true, 'text/html', [], 0, ['Content-Security-Policy-Report-Only' => "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='"]);

        $this->assertSame(
            "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='",
            $response->headers->get('Content-Security-Policy-Report-Only')
        );

        // report only does add report-only header if only the enforced header is present
        $response = $this->callListener($listener, '/', true, 'text/html', [], 0, ['Content-Security-Policy' => "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='"]);

        $this->assertSame(
            "script-src 'nonce-Ij+dwUNY004wIigo1Mp19Q=='",
            $response->headers->get('Content-Security-Policy')
        );
        $this->assertSame(
            "default-src default.example.org 'self'",
            $response->headers->get('Content-Security-Policy-Report-Only')
        );
    }

    public function testLegacyConstructorCreatesDirectiveSetBuilder(): void
    {
        $reportDirectiveSet = new DirectiveSet(new PolicyManager());
        $reportDirectiveSet->setDirective('script-src', 'https://report.deprecation-test.example.com');

        $enforceDirectiveSet = new DirectiveSet(new PolicyManager());
        $enforceDirectiveSet->setDirective('script-src', 'https://enforce.deprecation-test.example.com');

        $listener = new ContentSecurityPolicyListener($reportDirectiveSet, $enforceDirectiveSet, $this->nonceGenerator, $this->shaComputer, true, []);

        $response = $this->callListener($listener, '/', true);

        $this->assertSame('script-src https://report.deprecation-test.example.com', $response->headers->get('Content-Security-Policy-Report-Only'));
        $this->assertSame('script-src https://enforce.deprecation-test.example.com', $response->headers->get('Content-Security-Policy'));
    }

    public function testChangesThroughGetReportAreReflectedInTheHeader(): void
    {
        $listener = new ContentSecurityPolicyListener(
            new ConfigurationDirectiveSetBuilder(new PolicyManager(), [], 'report'),
            new ConfigurationDirectiveSetBuilder(new PolicyManager(), [], 'enforce'),
            $this->nonceGenerator,
            $this->shaComputer
        );

        $report = null;
        $this->assertSame([
            'Since nelmio/security-bundle 3.5: The "Nelmio\\SecurityBundle\\EventListener\\ContentSecurityPolicyListener::getReport()" method is deprecated and will be removed in 4.0: decorate the "nelmio_security.directive_set_builder.report" service to change the policy.',
        ], $this->collectDeprecations(static function () use ($listener, &$report): void {
            $report = $listener->getReport();
        }));
        $this->assertInstanceOf(DirectiveSet::class, $report);
        $report->setDirective('script-src', 'https://example.test');

        $response = $this->callListener($listener, '/', true);

        $header = $response->headers->get('Content-Security-Policy-Report-Only');
        $this->assertSame('script-src https://example.test', $header);
    }

    public function testChangesThroughGetEnforcementAreReflectedInTheHeader(): void
    {
        $listener = new ContentSecurityPolicyListener(
            new ConfigurationDirectiveSetBuilder(new PolicyManager(), [], 'report'),
            new ConfigurationDirectiveSetBuilder(new PolicyManager(), [], 'enforce'),
            $this->nonceGenerator,
            $this->shaComputer
        );

        $enforce = null;
        $this->assertSame([
            'Since nelmio/security-bundle 3.5: The "Nelmio\\SecurityBundle\\EventListener\\ContentSecurityPolicyListener::getEnforcement()" method is deprecated and will be removed in 4.0: decorate the "nelmio_security.directive_set_builder.enforce" service to change the policy.',
        ], $this->collectDeprecations(static function () use ($listener, &$enforce): void {
            $enforce = $listener->getEnforcement();
        }));
        $this->assertInstanceOf(DirectiveSet::class, $enforce);
        $enforce->setDirective('script-src', 'https://example.test');

        $response = $this->callListener($listener, '/', true);

        $header = $response->headers->get('Content-Security-Policy');
        $this->assertSame('script-src https://example.test', $header);
    }

    public function testTheNoncesSentInTheRequestHeadersAreReused(): void
    {
        $nonceGenerator = $this->createMock(NonceGeneratorInterface::class);
        $nonceGenerator->expects($this->never())->method('generate');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce', $nonceGenerator);
        $request = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $this->assertSame(self::SCRIPT_NONCE, $listener->getNonce('script'));
        $this->assertSame(self::STYLE_NONCE, $listener->getNonce('style'));

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-".self::SCRIPT_NONCE."'; style-src 'self' 'unsafe-inline' 'nonce-".self::STYLE_NONCE."'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    public function testEachUsageOnlyReusesTheNonceOfItsOwnHeader(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', null);
        $request = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $this->assertSame(self::SCRIPT_NONCE, $listener->getNonce('script'));
        $this->assertSame('generated', $listener->getNonce('style'));
    }

    public function testScriptsAndStylesKeepDistinctNoncesWhenTheRequestSendsNone(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('first', 'second');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $this->assertSame('first', $listener->getNonce('script'));
        $this->assertSame('second', $listener->getNonce('style'));
    }

    /**
     * @dataProvider provideNoncesThatAreNotReused
     */
    public function testANonceThatIsNotABase64NonceOfAtLeast128BitsIsNotReused(string $headerValue): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $request = $this->createRequestWithNonces($headerValue, $headerValue);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $this->assertSame('generated-script', $listener->getNonce('script'));
        $this->assertSame('generated-style', $listener->getNonce('style'));

        $response = $this->createHtmlResponse();
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-generated-script'; style-src 'self' 'unsafe-inline' 'nonce-generated-style'",
            $response->headers->get('Content-Security-Policy')
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNoncesThatAreNotReused(): iterable
    {
        yield 'empty' => [''];
        yield 'shorter than 128 bits' => ['MDEyMzQ1Njc4OWFiY2Q='];
        yield 'longer than 128 characters' => [str_repeat('A', 129)];
        yield 'a quote closing the nonce source' => ["MDEyMzQ1Njc4OWFiY2RlZg==' 'unsafe-inline"];
        yield 'a semicolon starting a directive' => ['MDEyMzQ1Njc4OWFiY2RlZg==;script-src:*'];
        yield 'a space' => ['MDEyMzQ1Njc4 OWFiY2RlZg=='];
        yield 'a trailing new line' => ["MDEyMzQ1Njc4OWFiY2RlZg==\n"];
        yield 'markup' => ['"><script>alert(1)</script>'];
        yield 'three padding characters' => ['MDEyMzQ1Njc4OWFiY2RlZg==='];
        yield 'padding in the middle' => ['MDEyMzQ1Njc4=OWFiY2RlZg=='];
    }

    public function testTheRequestHeadersAreIgnoredWhenTheyAreNotConfigured(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders(null, null);
        $request = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $this->assertSame('generated-script', $listener->getNonce('script'));
        $this->assertSame('generated-style', $listener->getNonce('style'));
    }

    public function testTheRequestHeadersOfASubRequestAreIgnored(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/'), true));

        $subRequest = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE, '/fragment');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $subRequest, false));

        $this->assertSame('generated-script', $listener->getNonce('script'));
        $this->assertSame('generated-style', $listener->getNonce('style'));
    }

    public function testTheNoncesOfRequestHeadersAreNotReusedByTheNextRequest(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $request = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));
        $this->assertSame(self::SCRIPT_NONCE, $listener->getNonce('script'));
        $this->assertSame(self::STYLE_NONCE, $listener->getNonce('style'));
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $this->createHtmlResponse()));

        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, Request::create('/next'), true));

        $this->assertSame('generated-script', $listener->getNonce('script'));
        $this->assertSame('generated-style', $listener->getNonce('style'));
    }

    public function testResetForgetsTheNoncesOfTheRequestHeaders(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $request = $this->createRequestWithNonces(self::SCRIPT_NONCE, self::STYLE_NONCE);
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));

        $listener->reset();

        // a template rendered outside of a request, by a worker for instance, gets new nonces
        $this->assertSame('generated-script', $listener->getNonce('script'));
        $this->assertSame('generated-style', $listener->getNonce('style'));
    }

    /**
     * @param list<'script'|'style'> $usages
     * @param list<string>           $expectedVary
     *
     * @dataProvider provideUsagesAndVary
     */
    public function testAResponseVariesOnTheHeadersOfTheNoncesItUses(array $usages, array $expectedVary): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders('X-CSP-Script-Nonce', 'X-CSP-Style-Nonce');
        $request = Request::create('/');
        $listener->onKernelRequest($this->createRequestEventWithKernel($this->kernel, $request, true));
        foreach ($usages as $usage) {
            $listener->getNonce($usage);
        }

        $response = $this->createHtmlResponse();
        $response->setVary('Accept-Encoding');
        $listener->onKernelResponse($this->createResponseEventWithKernel($this->kernel, $request, true, $response));

        $this->assertSame($expectedVary, $response->getVary());
    }

    /**
     * @return iterable<string, array{list<'script'|'style'>, list<string>}>
     */
    public static function provideUsagesAndVary(): iterable
    {
        yield 'no nonce' => [[], ['Accept-Encoding']];
        yield 'the script nonce' => [['script'], ['Accept-Encoding', 'X-CSP-Script-Nonce']];
        yield 'the style nonce' => [['style'], ['Accept-Encoding', 'X-CSP-Style-Nonce']];
        yield 'both nonces' => [['script', 'style'], ['Accept-Encoding', 'X-CSP-Script-Nonce', 'X-CSP-Style-Nonce']];
    }

    public function testAResponseDoesNotVaryWhenNoRequestHeaderIsConfigured(): void
    {
        $this->nonceGenerator
            ->method('generate')
            ->willReturn('generated-script', 'generated-style');

        $listener = $this->buildListenerWithNonceRequestHeaders(null, null);
        $response = $this->callListener($listener, '/', true, 'text/html', [], 1);

        $this->assertSame([], $response->getVary());
    }

    /**
     * @dataProvider provideSameHeaderNames
     */
    public function testScriptsAndStylesCannotShareARequestHeader(string $scriptHeader, string $styleHeader): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Scripts and styles need two distinct nonce request headers.');

        $this->buildListenerWithNonceRequestHeaders($scriptHeader, $styleHeader);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideSameHeaderNames(): iterable
    {
        yield 'same case' => ['X-CSP-Nonce', 'X-CSP-Nonce'];
        yield 'different case' => ['X-CSP-Nonce', 'x-csp-nonce'];
    }

    private function buildListenerWithNonceRequestHeaders(?string $scriptHeader, ?string $styleHeader, ?NonceGeneratorInterface $nonceGenerator = null): ContentSecurityPolicyListener
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives(['default-src' => "'self'"]);

        return new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock($directiveSet),
            $nonceGenerator ?? $this->nonceGenerator,
            $this->shaComputer,
            false,
            [],
            [],
            null,
            null,
            $scriptHeader,
            $styleHeader,
            false
        );
    }

    private function createRequestWithNonces(string $scriptNonce, string $styleNonce, string $path = '/'): Request
    {
        $request = Request::create($path);
        $request->headers->set('X-CSP-Script-Nonce', $scriptNonce);
        $request->headers->set('X-CSP-Style-Nonce', $styleNonce);

        return $request;
    }

    private function createHtmlResponse(): Response
    {
        $response = new Response();
        $response->headers->set('Content-Type', 'text/html');

        return $response;
    }

    /**
     * @param array<string, string|true> $directives
     * @param list<string>               $contentTypes
     * @param list<string>               $hosts
     */
    private function buildSimpleListener(array $directives, bool $reportOnly = false, bool $compatHeaders = true, array $contentTypes = [], array $hosts = []): ContentSecurityPolicyListener
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives($directives);

        $builder = $this->createDirectiveSetBuilderMock($directiveSet);
        $dummyBuilder = $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager()));

        // Scripts and styles get the distinct nonces of 4.0, see buildListenerWithDefaultNonces() for the shared one
        if ($reportOnly) {
            return new ContentSecurityPolicyListener($builder, $dummyBuilder, $this->nonceGenerator, $this->shaComputer, $compatHeaders, $hosts, $contentTypes, null, null, null, null, false);
        }

        return new ContentSecurityPolicyListener($dummyBuilder, $builder, $this->nonceGenerator, $this->shaComputer, $compatHeaders, $hosts, $contentTypes, null, null, null, null, false);
    }

    /**
     * Builds a listener with the default arguments, so that scripts and styles share their nonce.
     *
     * @param array<string, string|true> $directives
     */
    private function buildListenerWithDefaultNonces(array $directives): ContentSecurityPolicyListener
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives($directives);

        return new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock($directiveSet),
            $this->nonceGenerator,
            $this->shaComputer
        );
    }

    /**
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        $previousHandler = set_error_handler(static function (int $type, string $message, string $file = '', int $line = 0) use (&$deprecations, &$previousHandler): bool {
            if (\E_USER_DEPRECATED === $type) {
                $deprecations[] = $message;

                return true;
            }

            return null !== $previousHandler && false !== $previousHandler($type, $message, $file, $line);
        });

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }

    private function buildListenerWithDumpDataCollector(int $dumpsCount): ContentSecurityPolicyListener
    {
        $directiveSet = new DirectiveSet(new PolicyManager());
        $directiveSet->setDirectives(['default-src' => "default.example.org 'self'"]);

        $dumpDataCollector = $this->createMock(DumpDataCollector::class);
        $dumpDataCollector
            ->method('getDumpsCount')
            ->willReturn($dumpsCount);

        return new ContentSecurityPolicyListener(
            $this->createDirectiveSetBuilderMock(new DirectiveSet(new PolicyManager())),
            $this->createDirectiveSetBuilderMock($directiveSet),
            $this->nonceGenerator,
            $this->shaComputer,
            true,
            [],
            [],
            null,
            $dumpDataCollector
        );
    }

    private function createDirectiveSetBuilderMock(DirectiveSet $directiveSet): DirectiveSetBuilderInterface
    {
        $mock = $this->createMock(DirectiveSetBuilderInterface::class);
        $mock->method('buildDirectiveSet')->willReturn($directiveSet);

        return $mock;
    }

    /**
     * @param array{
     *  signatures?: array{
     *      script-src: list<string>
     *  },
     *  scripts?: list<string>,
     *  styles?: list<string>
     * } $digestData
     * @param array<string, string> $responseHeaders
     */
    private function callListener(ContentSecurityPolicyListener $listener, string $path, bool $mainReq, string $contentType = 'text/html', array $digestData = [], int $getNonce = 0, array $responseHeaders = []): Response
    {
        $request = Request::create($path);

        $event = $this->createRequestEventWithKernel(
            $this->kernel,
            $request,
            $mainReq
        );

        $listener->onKernelRequest($event);

        if (isset($digestData['scripts'])) {
            foreach ($digestData['scripts'] as $script) {
                $listener->addScript($script);
            }
        }
        if (isset($digestData['styles'])) {
            foreach ($digestData['styles'] as $style) {
                $listener->addStyle($style);
            }
        }

        if (isset($digestData['signatures'])) {
            foreach ($digestData['signatures'] as $type => $values) {
                foreach ($values as $value) {
                    $listener->addSha($type, $value);
                }
            }
        }

        for ($i = 0; $i < $getNonce; ++$i) {
            $listener->getNonce('script');
            $listener->getNonce('style');
        }

        $response = new Response();
        $response->headers->add(['content-type' => $contentType]);
        $response->headers->add($responseHeaders);

        $event = $this->createResponseEventWithKernel(
            $this->kernel,
            $request,
            $mainReq,
            $response
        );
        $listener->onKernelResponse($event);

        return $response;
    }
}
