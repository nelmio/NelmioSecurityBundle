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

use Nelmio\SecurityBundle\EventListener\ClickjackingListener;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelEvents;

class ClickjackingListenerTest extends ListenerTestCase
{
    private ClickjackingListener $listener;

    /**
     * @var array<string, array<string, string>>
     */
    private array $clickjackingPaths = [
        '^/frames/' => ['header' => 'ALLOW'],
        '/frames/' => ['header' => 'SAMEORIGIN'],
        '^.*\?[^\?]*foo=bar' => ['header' => 'ALLOW'],
        '/this/allow' => ['header' => 'ALLOW-FROM http://biz.domain.com'],
        '^/.*' => ['header' => 'DENY'],
        '.*' => ['header' => 'ALLOW'],
    ];

    protected function setUp(): void
    {
        $this->listener = new ClickjackingListener($this->clickjackingPaths);
    }

    #[DataProvider('provideClickjackingMatches')]
    public function testClickjackingMatches(string $path, ?string $result): void
    {
        $response = $this->callListener($this->listener, $path, true);
        $this->assertSame($result, $response->headers->get('X-Frame-Options'));
    }

    #[DataProvider('provideClickjackingMatches')]
    public function testClickjackingMatchesWithHost(string $path, ?string $result): void
    {
        $this->listener = new ClickjackingListener($this->clickjackingPaths, [], ['^foo\.com$', '\.example\.org$']);

        // Supported host should add header depending on path
        $hostAndPath = 'http://foo.com'.$path;
        $response = $this->callListener($this->listener, $hostAndPath, true);
        $this->assertSame($result, $response->headers->get('X-Frame-Options'));

        $hostAndPath = 'http://test.example.org'.$path;
        $response = $this->callListener($this->listener, $hostAndPath, true);
        $this->assertSame($result, $response->headers->get('X-Frame-Options'));

        // Not supported host should not add header
        $hostAndPath = 'http://localhost'.$path;
        $response = $this->callListener($this->listener, $hostAndPath, true);
        $this->assertNull($response->headers->get('X-Frame-Options'));
    }

    #[DataProvider('provideClickjackingPaths')]
    public function testClickjackingWithAlreadyDefinedHeader(string $path): void
    {
        $request = Request::create($path);
        $response = new Response();
        $response->headers->set('X-Frame-Options', 'ALLOW');

        $event = $this->createResponseEvent($request, true, $response);
        $this->listener->onKernelResponse($event);

        $this->assertSame('ALLOW', $response->headers->get('X-Frame-Options'));
    }

    /**
     * @return list<array{string, string|null}>
     */
    public static function provideClickjackingMatches(): array
    {
        return [
            ['', 'DENY'],
            ['/', 'DENY'],
            ['/test', 'DENY'],
            // the query string is not matched: the '^.*\?[^\?]*foo=bar' rule does not apply
            ['/path?test&foo=bar&another', 'DENY'],
            ['/path?foo=bar', 'DENY'],
            ['/frames/foo', null],
            ['/this/allow', 'ALLOW-FROM http://biz.domain.com'],
            ['/sub/frames/foo', 'SAMEORIGIN'],
        ];
    }

    /**
     * @return iterable<array{string}>
     */
    public static function provideClickjackingPaths(): iterable
    {
        foreach (self::provideClickjackingMatches() as [$path]) {
            yield [$path];
        }
    }

    /**
     * The router decodes the path: an encoded character must not move the request to another rule.
     *
     * @param array<string, array<string, string>> $paths
     */
    #[DataProvider('provideEncodedPaths')]
    public function testEncodedPathDoesNotEscapeTheRule(array $paths, string $uri, ?string $expected): void
    {
        $listener = new ClickjackingListener($paths);
        $response = $this->callListener($listener, $uri, true);

        $this->assertSame($expected, $response->headers->get('X-Frame-Options'));
    }

    public static function provideEncodedPaths(): iterable
    {
        $protectedSection = ['^/admin' => ['header' => 'DENY']];

        yield 'plain path' => [$protectedSection, '/admin/users', 'DENY'];
        yield 'encoded letter' => [$protectedSection, '/%61dmin/users', 'DENY'];
        yield 'encoded letter, lowercase hexadecimal' => [$protectedSection, '/adm%69n/users', 'DENY'];
        yield 'another path' => [$protectedSection, '/public', null];
        // the router does not decode twice: this is not the path of the protected section
        yield 'path encoded twice' => [$protectedSection, '/%2561dmin/users', null];
        yield 'encoded query string' => [$protectedSection, '/public%3F/admin', null];

        $encodedPattern = ['^/caf%C3%A9' => ['header' => 'SAMEORIGIN'], '^/' => ['header' => 'DENY']];

        yield 'a pattern written encoded still matches' => [$encodedPattern, '/caf%C3%A9', 'SAMEORIGIN'];

        $decodedPattern = ['^/café' => ['header' => 'SAMEORIGIN'], '^/' => ['header' => 'DENY']];

        yield 'a pattern written decoded matches' => [$decodedPattern, '/caf%C3%A9', 'SAMEORIGIN'];
    }

    /**
     * The router reads the path that follows the front controller: naming the front controller in the URL
     * must not move the request to another rule.
     *
     * @param array<string, array<string, string>> $paths
     */
    #[DataProvider('provideFrontControllerPaths')]
    public function testFrontControllerInTheUrlDoesNotEscapeTheRule(array $paths, string $uri, string $scriptName, ?string $expected): void
    {
        $request = Request::create($uri, 'GET', [], [], [], ['SCRIPT_NAME' => $scriptName, 'SCRIPT_FILENAME' => '/srv/public'.$scriptName]);
        $response = new Response();

        (new ClickjackingListener($paths))->onKernelResponse($this->createResponseEvent($request, true, $response));

        $this->assertSame($expected, $response->headers->get('X-Frame-Options'));
    }

    public static function provideFrontControllerPaths(): iterable
    {
        $protectedSection = ['^/admin' => ['header' => 'DENY']];

        yield 'without front controller' => [$protectedSection, '/admin/users', '/index.php', 'DENY'];
        yield 'front controller in the URL' => [$protectedSection, '/index.php/admin/users', '/index.php', 'DENY'];
        yield 'front controller and encoded path' => [$protectedSection, '/index.php/%61dmin/users', '/index.php', 'DENY'];
        yield 'front controller and query string' => [$protectedSection, '/index.php/admin/users?a=b', '/index.php', 'DENY'];
        yield 'application in a directory' => [$protectedSection, '/shop/admin/users', '/shop/index.php', 'DENY'];
        yield 'front controller, another path' => [$protectedSection, '/index.php/public', '/index.php', null];
        yield 'front controller, pattern in the query string' => [$protectedSection, '/index.php/public?/admin', '/index.php', null];

        // a pattern written for the whole path of an application installed in a directory still matches
        $wholePath = ['^/shop/admin' => ['header' => 'DENY']];

        yield 'pattern with the directory' => [$wholePath, '/shop/admin/users', '/shop/index.php', 'DENY'];
        yield 'pattern with the directory, another path' => [$wholePath, '/shop/public', '/shop/index.php', null];
        yield 'pattern with the directory and a query string' => [$wholePath, '/shop/admin/users?a=b', '/shop/index.php', 'DENY'];
    }

    /**
     * The query string is chosen by whoever builds the link: it must not select the rule.
     *
     * @param array<string, array<string, string>> $paths
     */
    #[DataProvider('provideQueryStrings')]
    public function testQueryStringDoesNotSelectTheRule(array $paths, string $uri, ?string $expected): void
    {
        $response = $this->callListener(new ClickjackingListener($paths), $uri, true);

        $this->assertSame($expected, $response->headers->get('X-Frame-Options'));
    }

    public static function provideQueryStrings(): iterable
    {
        $allowEmbed = ['/embed/' => ['header' => 'ALLOW'], '^/.*' => ['header' => 'DENY']];
        yield 'ALLOW rule reached through a parameter value' => [$allowEmbed, '/admin/delete?x=/embed/', 'DENY'];
        yield 'ALLOW rule reached through a parameter name' => [$allowEmbed, '/admin/delete?/embed/', 'DENY'];
        yield 'ALLOW rule reached through an encoded query' => [$allowEmbed, '/admin/delete?x=1&y=%2F&z=/embed/#', 'DENY'];

        $sameOriginFrames = ['/frames/' => ['header' => 'SAMEORIGIN'], '^/.*' => ['header' => 'DENY']];
        yield 'weaker rule reached through the query string' => [$sameOriginFrames, '/secret?next=/frames/', 'DENY'];

        $queryRule = ['^.*\?[^\?]*foo=bar' => ['header' => 'ALLOW'], '^/.*' => ['header' => 'DENY']];
        yield 'rule written against the query string' => [$queryRule, '/path?foo=bar', 'DENY'];

        $exactWidget = ['^/widget$' => ['header' => 'ALLOW'], '^/.*' => ['header' => 'DENY']];
        yield 'query string does not defeat an anchored rule' => [$exactWidget, '/widget?utm_source=mail', null];
    }

    /**
     * @param array<string, array<string, string>> $paths
     */
    #[DataProvider('providePathsWithoutAmbiguity')]
    public function testPathStillSelectsTheRule(array $paths, string $uri, ?string $expected): void
    {
        $response = $this->callListener(new ClickjackingListener($paths), $uri, true);

        $this->assertSame($expected, $response->headers->get('X-Frame-Options'));
    }

    public static function providePathsWithoutAmbiguity(): iterable
    {
        $allowEmbed = ['/embed/' => ['header' => 'ALLOW'], '^/.*' => ['header' => 'DENY']];
        yield [$allowEmbed, '/embed/video', null];
        yield [$allowEmbed, '/embed/video?autoplay=1', null];
        yield [$allowEmbed, '/shop/embed/video', null];
        yield [$allowEmbed, '/admin/delete', 'DENY'];
        yield [$allowEmbed, '/admin/delete?confirm=1', 'DENY'];
        yield [$allowEmbed, '/', 'DENY'];
        yield [$allowEmbed, '/?', 'DENY'];
        yield [$allowEmbed, '', 'DENY'];

        $exactWidget = ['^/widget$' => ['header' => 'ALLOW'], '^/.*' => ['header' => 'DENY']];
        yield [$exactWidget, '/widget', null];
        yield [$exactWidget, '/widgets', 'DENY'];
        yield [$exactWidget, '/WIDGET', null];

        yield [['^/message/write' => ['header' => 'DENY']], '/message/write?to=1', 'DENY'];
        yield [['^/message/write' => ['header' => 'DENY']], '/message/read?next=/message/write', null];
        yield [['^/local/' => ['header' => 'SAMEORIGIN']], '/local/page?x=1', 'SAMEORIGIN'];
    }

    public function testTheHeaderIsSetWhenTheResponseIsDispatched(): void
    {
        $dispatcher = new EventDispatcher();
        $dispatcher->addSubscriber($this->listener);
        $response = new Response();

        $dispatcher->dispatch($this->createResponseEvent(Request::create('/test'), true, $response), KernelEvents::RESPONSE);

        $this->assertSame('DENY', $response->headers->get('X-Frame-Options'));
    }

    public function testClickjackingSkipsSubReqs(): void
    {
        $response = $this->callListener($this->listener, '/', false);
        $this->assertNull($response->headers->get('X-Frame-Options'));
    }

    public function testClickjackingSkipsOnRedirection(): void
    {
        $request = Request::create('/');
        $response = new RedirectResponse('/redirect');

        $event = $this->createResponseEvent($request, true, $response);
        $this->listener->onKernelResponse($event);
        $this->assertNull($response->headers->get('X-Frame-Options'));
    }

    #[DataProvider('provideContentTypeForRestrictions')]
    public function testClickjackingWithContentTypes(string $contentType, ?string $result): void
    {
        $this->listener = new ClickjackingListener([
            '^/frames/' => ['header' => 'ALLOW'],
            '/frames/' => ['header' => 'SAMEORIGIN'],
            '^/.*' => ['header' => 'DENY'],
            '.*' => ['header' => 'ALLOW'],
        ], ['text/html']);

        $response = $this->callListener($this->listener, '/', true, $contentType);
        $this->assertSame($result, $response->headers->get('X-Frame-Options'));
    }

    public static function provideContentTypeForRestrictions(): array
    {
        return [
            ['application/json', null],
            ['text/html', 'DENY'],
        ];
    }

    private function callListener(ClickjackingListener $listener, string $path, bool $mainReq, string $contentType = 'text/html'): Response
    {
        $request = Request::create($path);
        $response = new Response();
        $response->headers->add(['content-type' => $contentType]);

        $event = $this->createResponseEvent($request, $mainReq, $response);
        $listener->onKernelResponse($event);

        return $response;
    }
}
