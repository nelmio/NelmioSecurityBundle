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

use Nelmio\SecurityBundle\EventListener\CrossOriginPolicyListener;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class CrossOriginPolicyListenerTest extends ListenerTestCase
{
    /**
     * The query string is chosen by whoever builds the link: it must not select the rule.
     */
    #[DataProvider('provideQueryStrings')]
    public function testQueryStringDoesNotSelectTheRule(string $uri, string $expectedCorp, string $expectedCoop): void
    {
        $listener = new CrossOriginPolicyListener([
            '/embed' => ['corp' => 'cross-origin', 'coop' => 'unsafe-none'],
            '^/' => ['corp' => 'same-origin', 'coop' => 'same-origin'],
        ]);

        $response = $this->callListener($listener, $uri);

        $this->assertSame($expectedCorp, $response->headers->get('Cross-Origin-Resource-Policy'));
        $this->assertSame($expectedCoop, $response->headers->get('Cross-Origin-Opener-Policy'));
    }

    public static function provideQueryStrings(): iterable
    {
        yield 'path of the permissive rule' => ['/embed/video', 'cross-origin', 'unsafe-none'];
        yield 'path of the permissive rule, with a query string' => ['/embed/video?id=1', 'cross-origin', 'unsafe-none'];
        yield 'another path' => ['/account', 'same-origin', 'same-origin'];
        yield 'pattern in the query string' => ['/account?next=/embed', 'same-origin', 'same-origin'];
        yield 'pattern in the query string of the root' => ['/?/embed', 'same-origin', 'same-origin'];
    }

    /**
     * The router decodes the path: an encoded character must not move the request to another rule.
     *
     * @param array<string, array{coop: string}> $paths
     */
    #[DataProvider('provideEncodedPaths')]
    public function testEncodedPathDoesNotEscapeTheRule(array $paths, string $uri, ?string $expectedCoop): void
    {
        $response = $this->callListener(new CrossOriginPolicyListener($paths), $uri);

        $this->assertSame($expectedCoop, $response->headers->get('Cross-Origin-Opener-Policy'));
    }

    public static function provideEncodedPaths(): iterable
    {
        $protectedSection = ['^/admin' => ['coop' => 'same-origin']];

        yield 'plain path' => [$protectedSection, '/admin/users', 'same-origin'];
        yield 'encoded letter' => [$protectedSection, '/%61dmin/users', 'same-origin'];
        yield 'another path' => [$protectedSection, '/public', null];
        // the router does not decode twice: this is not the path of the protected section
        yield 'path encoded twice' => [$protectedSection, '/%2561dmin/users', null];

        $encodedPattern = ['^/caf%C3%A9' => ['coop' => 'same-origin-allow-popups'], '^/' => ['coop' => 'same-origin']];

        yield 'a pattern written encoded still matches' => [$encodedPattern, '/caf%C3%A9', 'same-origin-allow-popups'];
    }

    public function testEmptyPathIsMatchedAsTheRoot(): void
    {
        $listener = new CrossOriginPolicyListener(['^/$' => ['corp' => 'same-site']]);

        $this->assertSame('same-site', $this->callListener($listener, '/')->headers->get('Cross-Origin-Resource-Policy'));
        $this->assertSame('same-site', $this->callListener($listener, '/?a=b')->headers->get('Cross-Origin-Resource-Policy'));
    }

    private function callListener(CrossOriginPolicyListener $listener, string $uri): Response
    {
        $response = new Response();
        $listener->onKernelResponse($this->createResponseEvent(Request::create($uri), true, $response));

        return $response;
    }
}
