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

use Nelmio\SecurityBundle\EventListener\ExternalRedirectListener;
use Nelmio\SecurityBundle\ExternalRedirect\AllowListBasedTargetValidator;
use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Exception\BadRequestException;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

class ExternalRedirectListenerTest extends ListenerTestCase
{
    #[DataProvider('provideRedirectMatcher')]
    public function testRedirectMatcher(string $source, string $target, bool $expected): void
    {
        $listener = new ExternalRedirectListener(true);
        try {
            $result = $listener->isExternalRedirect($source, $target);
        } catch (BadRequestException $e) {
            $result = true;
        }
        $this->assertSame($expected, $result);
    }

    public static function provideRedirectMatcher(): array
    {
        return [
            // internal
            ['http://test.org/', 'http://test.org/foo', false],
            ['http://test.org/', 'https://test.org/foo', false],
            ['http://test.org/', '/foo', false],
            ['http://test.org/', 'foo', false],
            ['http://test.org/', 'http://test.org/?\\', false],
            ['http://test.org/', 'http://test.org/#\\', false],

            // external
            ['http://test.org/', 'http://example.org/foo', true],
            ['http://test.org/', 'http://foo.test.org/', true],
            ['http://test.org/', 'http://test.org.com/', true],
            ['http://test.org/', 'http://foo.com/http://test.org/', true],
            ['http://test.org/', '//foo.com/', true],
            ['http://test.org/', "\r".'http://foo.com/', true],
            ['http://test.org/', "\0\0".'http://foo.com/', true],
            ['http://test.org/', '  http://foo.com/', true],
            ['http://test.org/', '  http://test.org/', true],
            ['http://test.org/', "\r".'http://test.org/', true],
            ['http://test.org/', "\0".'http://test.org/', true],
            ['http://test.org/', 'http://\test.org/', true],
            ['http://test.org/', 'http://evil.com\@test.org/', true],
        ];
    }

    #[DataProvider('provideInvalidTargets')]
    public function testRejectsAnInvalidTarget(string $target, string $message): void
    {
        $listener = new ExternalRedirectListener(true);

        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessageIsOrContains($message);

        $listener->isExternalRedirect('http://test.org/', $target);
    }

    public static function provideInvalidTargets(): iterable
    {
        yield 'backslash in the authority' => ['http://\test.org/', 'Invalid URI: A URI cannot contain a backslash.'];
        yield 'carriage return in the path' => ["http://test.org/a\rb", 'Invalid URI: A URI cannot contain CR/LF/TAB characters.'];
        yield 'line feed in the path' => ["http://test.org/a\nSet-Cookie: a=b", 'Invalid URI: A URI cannot contain CR/LF/TAB characters.'];
        yield 'tab in the host' => ["http://test.org\t.evil.com/", 'Invalid URI: A URI cannot contain CR/LF/TAB characters.'];
        yield 'leading control character' => ["\0http://test.org/", 'Invalid URI: A URI must not start nor end with ASCII control characters or spaces.'];
        yield 'trailing space' => ['http://test.org/ ', 'Invalid URI: A URI must not start nor end with ASCII control characters or spaces.'];
        yield 'trailing control character' => ["http://test.org/\x1f", 'Invalid URI: A URI must not start nor end with ASCII control characters or spaces.'];
    }

    public function testTheSourceMustIncludeAHost(): void
    {
        $listener = new ExternalRedirectListener(true);

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains('The source url must include a host name.');

        $listener->isExternalRedirect('/foo', 'http://bar.com/');
    }

    public function testRedirectsAreAbortedByDefaultWithA403(): void
    {
        $listener = new ExternalRedirectListener();

        try {
            $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com/');
            $this->fail('The redirect should have been aborted.');
        } catch (HttpException $e) {
            $this->assertSame(403, $e->getStatusCode());
            $this->assertSame('Invalid Redirect Given: http://bar.com/', $e->getMessage());
        }
    }

    public function testARedirectNeitherAbortedNorOverriddenIsLogged(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with('External redirect detected from http://foo.com/ to http://bar.com/');

        $listener = new ExternalRedirectListener(false, null, null, null, $logger);
        $response = $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com/');

        $this->assertSame('http://bar.com/', $response->headers->get('Location'));
    }

    public function testAnAllowedRedirectIsNotLogged(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->never())->method('warning');

        $listener = new ExternalRedirectListener(false, null, null, ['bar.com'], $logger);
        $response = $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com/');

        $this->assertSame('http://bar.com/', $response->headers->get('Location'));
    }

    public function testRedirectsCannotBeAbortedAndOverridden(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains('The ExternalRedirectListener can not abort *and* override redirects at the same time.');

        new ExternalRedirectListener(true, '/override');
    }

    public function testTheTargetValidatorMustBeAHostListARegularExpressionOrATargetValidator(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains('$targetValidator should be an array of hosts, a regular expression, or an implementation of TargetValidator.');

        new ExternalRedirectListener(true, null, null, new \stdClass()); // @phpstan-ignore argument.type
    }

    public function testAnOverrideRouteNeedsAUrlGenerator(): void
    {
        $listener = new ExternalRedirectListener(false, 'blocked_redirect');

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessageIsOrContains('The listener needs a router/UrlGeneratorInterface object to override invalid redirects with routes');

        $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com/');
    }

    public function testOnlyRedirectsAreChecked(): void
    {
        $listener = new ExternalRedirectListener(true);
        $response = new Response('', 200, ['Location' => 'http://bar.com/']);

        $listener->onKernelResponse($this->createResponseEvent(Request::create('http://foo.com/'), true, $response));

        $this->assertSame('http://bar.com/', $response->headers->get('Location'));
    }

    public function testARedirectWithoutLocationIsLeftAlone(): void
    {
        $listener = new ExternalRedirectListener(true);
        $response = new Response('', 302);

        $listener->onKernelResponse($this->createResponseEvent(Request::create('http://foo.com/'), true, $response));

        $this->assertFalse($response->headers->has('Location'));
    }

    /**
     * Targets that PHP's parse_url() does not see as having a host, but that browsers
     * resolve to another host (WHATWG URL parsing of "special" schemes).
     */
    #[DataProvider('provideAmbiguousTargets')]
    public function testAmbiguousTargetIsRejected(string $source, string $target, string $expectedMessage): void
    {
        $listener = new ExternalRedirectListener(true);

        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessageIsOrContains($expectedMessage);

        $listener->isExternalRedirect($source, $target);
    }

    public static function provideAmbiguousTargets(): iterable
    {
        $emptyAuthority = 'Invalid URI: The authority of a URI cannot be empty.';
        $missingSlashes = 'Invalid URI: The "http" and "https" schemes must be followed by "//".';
        $unparsable = 'Invalid URI: The URI cannot be parsed.';

        foreach (['http://test.org/', 'https://test.org/'] as $source) {
            // browsers skip the extra slashes: these all lead to evil.com
            yield [$source, '///evil.com', $emptyAuthority];
            yield [$source, '////evil.com/foo', $emptyAuthority];
            yield [$source, 'http:///evil.com', $emptyAuthority];
            yield [$source, 'https:///evil.com', $emptyAuthority];
            yield [$source, 'HTTP:///evil.com', $emptyAuthority];

            // when the scheme differs from the one of the current page, browsers read an authority
            yield [$source, 'http:evil.com', $missingSlashes];
            yield [$source, 'https:evil.com', $missingSlashes];
            yield [$source, 'http:/evil.com', $missingSlashes];
            yield [$source, 'https:/evil.com', $missingSlashes];
            yield [$source, 'HtTpS:evil.com', $missingSlashes];

            // no way to tell where these lead
            yield [$source, 'http://evil.com:99999/', $unparsable];
            yield [$source, '//evil.com:99999/', $unparsable];
            yield [$source, 'http://', $unparsable];
        }
    }

    #[DataProvider('provideAmbiguousRedirectTargets')]
    public function testAmbiguousTargetIsNotRedirectedTo(string $target): void
    {
        $listener = new ExternalRedirectListener(true, null, null, ['allowed.com']);

        $this->expectException(BadRequestException::class);

        $this->filterResponse($listener, 'https://test.org/login', $target);
    }

    public static function provideAmbiguousRedirectTargets(): array
    {
        return [
            ['///evil.com'],
            ['http:///evil.com'],
            ['http:evil.com'],
            ['http:/evil.com'],
        ];
    }

    #[DataProvider('provideUnambiguousTargets')]
    public function testUnambiguousTargetIsStillClassified(string $target, bool $expected): void
    {
        $listener = new ExternalRedirectListener(true);

        $this->assertSame($expected, $listener->isExternalRedirect('https://test.org/login', $target));
    }

    public static function provideUnambiguousTargets(): array
    {
        return [
            // internal
            ['', false],
            ['/', false],
            ['/foo//bar', false],
            ['/foo:80/bar', false],
            ['/a:1', false],
            ['/?next=///evil.com', false],
            ['/?next=http:evil.com', false],
            ['?next=http:///evil.com', false],
            ['#http:evil.com', false],
            ['foo/bar', false],
            ['http/foo', false],
            ['mailto:someone@example.org', false],
            ['https://test.org', false],
            ['http://test.org:8080/foo', false],
            ['//test.org/foo', false],

            // external
            ['https://example.org/', true],
            ['//example.org', true],
            ['http://test.org@example.org/', true],
        ];
    }

    public function testInternalRedirectWithColonInPathIsKept(): void
    {
        $listener = new ExternalRedirectListener(true);

        $response = $this->filterResponse($listener, 'https://test.org/login', '/foo:80/bar');

        $this->assertSame('/foo:80/bar', $response->headers->get('Location'));
    }

    public function testRedirectAbort(): void
    {
        $this->expectException(HttpException::class);

        $listener = new ExternalRedirectListener(true);
        $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com/');
    }

    #[DataProvider('provideRedirectOverrides')]
    public function testRedirectOverridesWithForwardAs(
        string $override,
        ?string $forwardAs,
        string $target,
        string $expected
    ): void {
        $listener = new ExternalRedirectListener(false, $override, $forwardAs);
        $response = $this->filterResponse($listener, 'http://foo.com/', $target);

        $this->assertTrue($response->isRedirect());
        $this->assertSame($expected, $response->headers->get('Location'));
    }

    public static function provideRedirectOverrides(): iterable
    {
        $target = 'http://bar.com/';

        yield 'simple override' => [
            '/override',
            null,
            $target,
            '/override',
        ];

        yield 'with forwardAs' => [
            '/override',
            'redirect_to',
            $target,
            \sprintf('/override?redirect_to=%s', urlencode($target)),
        ];

        yield 'override with parameter and with forwardAs' => [
            '/override?param=value',
            'redirect_to',
            $target,
            \sprintf('/override?param=value&redirect_to=%s', urlencode($target)),
        ];
    }

    public function testRedirectSkipsAllowedTargets(): void
    {
        $listener = new ExternalRedirectListener(true, null, null, new AllowListBasedTargetValidator(['bar.com']));

        $response = $this->filterResponse($listener, 'http://foo.com/', 'http://bar.com');
        $this->assertTrue($response->isRedirect());
    }

    public function testExternalRedirectResponseSkipsAllowedTargets(): void
    {
        $listener = new ExternalRedirectListener(true, null, null, new AllowListBasedTargetValidator(['bar.com']));

        $response = $this->filterRedirectResponse($listener, 'http://foo.com/', 'http://allowed.com', ['allowed.com']);
        $this->assertTrue($response->isRedirect());
    }

    public function testExternalRedirectResponseSkipsGlobalAllowedTargets(): void
    {
        $listener = new ExternalRedirectListener(true, null, null, new AllowListBasedTargetValidator(['bar.com']));

        $response = $this->filterRedirectResponse($listener, 'http://foo.com/', 'http://bar.com', ['allowed.com']);
        $this->assertTrue($response->isRedirect());
    }

    public function testExternalRedirectResponseAborts(): void
    {
        $this->expectException(HttpException::class);
        $listener = new ExternalRedirectListener(true, null, null, new AllowListBasedTargetValidator(['bar.com']));

        $response = $this->filterRedirectResponse($listener, 'http://foo.com/', 'http://not-allowed.com', ['allowed.com']);
        $this->assertTrue($response->isRedirect());
    }

    /**
     * @param list<string> $allowList
     */
    #[DataProvider('provideRedirectAllowedListFailing')]
    public function testRedirectDoesNotSkipNonAllowedDomains(array $allowList, string $domain): void
    {
        $this->expectException(HttpException::class);

        $listener = new ExternalRedirectListener(true, null, null, $allowList);

        $this->filterResponse($listener, 'http://foo.com/', 'http://'.$domain.'/');
    }

    public static function provideRedirectAllowedListFailing(): array
    {
        return [
            [['bar.com', 'baz.com'], 'abaz.com'],
            [['bar.com', 'baz.com'], 'moo.com'],
            [['.co.uk'], 'telco.uk'],
            [[], 'bar.com'],
        ];
    }

    /**
     * @param list<string> $allowList
     */
    #[DataProvider('provideRedirectAllowedListPassing')]
    public function testRedirectSkipsAllowedDomains(array $allowList, string $domain): void
    {
        $listener = new ExternalRedirectListener(true, null, null, $allowList);

        $response = $this->filterResponse($listener, 'http://foo.com/', 'http://'.$domain.'/');

        $this->assertTrue($response->isRedirect());
    }

    public static function provideRedirectAllowedListPassing(): array
    {
        return [
            [['bar.com', 'baz.com'], 'bar.com'],
            [['bar.com', 'baz.com'], '.baz.com'],
            [['bar.com', 'baz.com'], 'foo.baz.com'],
            [['.co.uk'], 'tel.co.uk'],
        ];
    }

    public function testListenerSkipsSubReqs(): void
    {
        $listener = new ExternalRedirectListener(true);
        $request = Request::create('http://test.org/');

        $response = new RedirectResponse('http://foo.com/');

        $event = $this->createResponseEvent($request, false, $response);
        $listener->onKernelResponse($event);

        $this->assertTrue($response->isRedirect());
        $this->assertSame('http://foo.com/', $response->headers->get('Location'));
    }

    private function filterResponse(ExternalRedirectListener $listener, string $source, string $target): RedirectResponse
    {
        $request = Request::create($source);

        $response = new RedirectResponse($target);

        $event = $this->createResponseEvent($request, true, $response);
        $listener->onKernelResponse($event);

        return $response;
    }

    /**
     * @param string[] $allowedHosts
     */
    private function filterRedirectResponse(
        ExternalRedirectListener $listener,
        string $source,
        string $target,
        array $allowedHosts
    ): ExternalRedirectResponse {
        $request = Request::create($source);
        $response = new ExternalRedirectResponse($target, $allowedHosts);

        $event = $this->createResponseEvent($request, true, $response);
        $listener->onKernelResponse($event);

        return $response;
    }
}
