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

    /**
     * The router reads the path that follows the front controller: naming the front controller in the URL
     * must not move the request to another rule.
     *
     * @param array<string, array{coop: string}> $paths
     */
    #[DataProvider('provideFrontControllerPaths')]
    public function testFrontControllerInTheUrlDoesNotEscapeTheRule(array $paths, string $uri, string $scriptName, ?string $expected): void
    {
        $request = Request::create($uri, 'GET', [], [], [], ['SCRIPT_NAME' => $scriptName, 'SCRIPT_FILENAME' => '/srv/public'.$scriptName]);
        $response = new Response();

        (new CrossOriginPolicyListener($paths))->onKernelResponse($this->createResponseEvent($request, true, $response));

        $this->assertSame($expected, $response->headers->get('Cross-Origin-Opener-Policy'));
    }

    public static function provideFrontControllerPaths(): iterable
    {
        $protectedSection = ['^/admin' => ['coop' => 'same-origin']];

        yield 'without front controller' => [$protectedSection, '/admin/users', '/index.php', 'same-origin'];
        yield 'front controller in the URL' => [$protectedSection, '/index.php/admin/users', '/index.php', 'same-origin'];
        yield 'front controller and encoded path' => [$protectedSection, '/index.php/%61dmin/users', '/index.php', 'same-origin'];
        yield 'front controller and query string' => [$protectedSection, '/index.php/admin/users?a=b', '/index.php', 'same-origin'];
        yield 'application in a directory' => [$protectedSection, '/shop/admin/users', '/shop/index.php', 'same-origin'];
        yield 'front controller, another path' => [$protectedSection, '/index.php/public', '/index.php', null];
        yield 'front controller, pattern in the query string' => [$protectedSection, '/index.php/public?/admin', '/index.php', null];

        // a pattern written for the whole path of an application installed in a directory still matches
        $wholePath = ['^/shop/admin' => ['coop' => 'same-origin']];

        yield 'pattern with the directory' => [$wholePath, '/shop/admin/users', '/shop/index.php', 'same-origin'];
        yield 'pattern with the directory, another path' => [$wholePath, '/shop/public', '/shop/index.php', null];
        yield 'pattern with the directory and a query string' => [$wholePath, '/shop/admin/users?a=b', '/shop/index.php', 'same-origin'];
    }

    public function testEmptyPathIsMatchedAsTheRoot(): void
    {
        $listener = new CrossOriginPolicyListener(['^/$' => ['corp' => 'same-site']]);

        $this->assertSame('same-site', $this->callListener($listener, '/')->headers->get('Cross-Origin-Resource-Policy'));
        $this->assertSame('same-site', $this->callListener($listener, '/?a=b')->headers->get('Cross-Origin-Resource-Policy'));
    }

    /**
     * A header the response already carries is kept; the headers it does not carry are still added.
     *
     * @param array{coep?: string, coop?: string, corp?: string, report_only?: bool, report_to?: string} $rule
     * @param array<string, string>                                                                      $expected
     */
    #[DataProvider('provideExistingHeaders')]
    public function testAnExistingHeaderIsKept(array $rule, string $header, string $value, array $expected): void
    {
        $response = new Response();
        $response->headers->set($header, $value);

        (new CrossOriginPolicyListener(['^/' => $rule]))->onKernelResponse($this->createResponseEvent(Request::create('/'), true, $response));

        foreach ($expected as $name => $expectedValue) {
            $this->assertSame([$expectedValue], $response->headers->all(strtolower($name)), $name);
        }
    }

    public static function provideExistingHeaders(): iterable
    {
        $rule = ['coep' => 'require-corp', 'coop' => 'same-origin', 'corp' => 'same-origin', 'report_to' => 'coop'];

        yield 'COEP' => [$rule, 'Cross-Origin-Embedder-Policy', 'unsafe-none', [
            'Cross-Origin-Embedder-Policy' => 'unsafe-none',
            'Cross-Origin-Opener-Policy' => 'same-origin; report-to="coop"',
            'Cross-Origin-Resource-Policy' => 'same-origin',
        ]];
        yield 'COOP' => [$rule, 'Cross-Origin-Opener-Policy', 'same-origin-allow-popups', [
            'Cross-Origin-Embedder-Policy' => 'require-corp; report-to="coop"',
            'Cross-Origin-Opener-Policy' => 'same-origin-allow-popups',
            'Cross-Origin-Resource-Policy' => 'same-origin',
        ]];
        yield 'CORP' => [$rule, 'Cross-Origin-Resource-Policy', 'cross-origin', [
            'Cross-Origin-Embedder-Policy' => 'require-corp; report-to="coop"',
            'Cross-Origin-Opener-Policy' => 'same-origin; report-to="coop"',
            'Cross-Origin-Resource-Policy' => 'cross-origin',
        ]];

        $reportOnly = ['coep' => 'require-corp', 'coop' => 'same-origin', 'report_only' => true];

        yield 'COEP report-only' => [$reportOnly, 'Cross-Origin-Embedder-Policy-Report-Only', 'credentialless', [
            'Cross-Origin-Embedder-Policy-Report-Only' => 'credentialless',
            'Cross-Origin-Opener-Policy-Report-Only' => 'same-origin',
        ]];
        yield 'COOP report-only' => [$reportOnly, 'Cross-Origin-Opener-Policy-Report-Only', 'same-origin-allow-popups', [
            'Cross-Origin-Embedder-Policy-Report-Only' => 'require-corp',
            'Cross-Origin-Opener-Policy-Report-Only' => 'same-origin-allow-popups',
        ]];
        // an enforced header set by the application does not stop the report-only header of the rule
        yield 'COOP enforced, rule in report-only' => [$reportOnly, 'Cross-Origin-Opener-Policy', 'same-origin-allow-popups', [
            'Cross-Origin-Opener-Policy' => 'same-origin-allow-popups',
            'Cross-Origin-Opener-Policy-Report-Only' => 'same-origin',
        ]];
    }

    private function callListener(CrossOriginPolicyListener $listener, string $uri): Response
    {
        $response = new Response();
        $listener->onKernelResponse($this->createResponseEvent(Request::create($uri), true, $response));

        return $response;
    }
}
