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

namespace Nelmio\SecurityBundle\Tests\Twig;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\SecurityHeaders;
use Nelmio\SecurityBundle\Twig\SecurityHeadersExtension;
use Nelmio\SecurityBundle\Twig\SecurityHeadersRuntime;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Twig\Environment;
use Twig\Error\RuntimeError;
use Twig\Loader\ArrayLoader;
use Twig\RuntimeLoader\FactoryRuntimeLoader;

final class SecurityHeadersExtensionTest extends TestCase
{
    public function testATemplateAddsSources(): void
    {
        $request = new Request();

        $output = $this->createTwig($request, [
            'video.html.twig' => '{{ csp_add_source("frame-src", "https://player.vimeo.com") }}<iframe src="https://player.vimeo.com/video/1"></iframe>',
        ])->render('video.html.twig');

        $this->assertSame('<iframe src="https://player.vimeo.com/video/1"></iframe>', $output);
        $changes = PolicyChanges::of($request)->all();
        $this->assertCount(1, $changes);
        $this->assertSame(PolicyChange::ADD, $changes[0]->getOperation());
        $this->assertSame('frame-src', $changes[0]->getDirective());
        $this->assertSame(['https://player.vimeo.com'], $changes[0]->getSources());
        $this->assertSame([PolicyChange::ENFORCE, PolicyChange::REPORT], $changes[0]->getPolicies());
        $this->assertSame('csp_add_source() in video.html.twig', $changes[0]->getOrigin());
    }

    public function testATemplateAddsSourcesToOnePolicy(): void
    {
        $request = new Request();

        $this->createTwig($request, [
            'map.html.twig' => '{{ csp_add_source("img-src", ["https://tiles.example.org", "https://cdn.example.org"], "report") }}',
        ])->render('map.html.twig');

        $changes = PolicyChanges::of($request)->all();
        $this->assertSame(['https://tiles.example.org', 'https://cdn.example.org'], $changes[0]->getSources());
        $this->assertSame([PolicyChange::REPORT], $changes[0]->getPolicies());
    }

    public function testTheChangeNamesTheTemplateCallingTheFunction(): void
    {
        $request = new Request();

        $this->createTwig($request, [
            'page.html.twig' => '{% block body %}{% include "_video.html.twig" %}{% endblock %}',
            '_video.html.twig' => '{% set iframe %}{{ csp_add_source("frame-src", "https://player.vimeo.com") }}{% endset %}{{ iframe }}',
        ])->render('page.html.twig');

        $this->assertSame('csp_add_source() in _video.html.twig', PolicyChanges::of($request)->all()[0]->getOrigin());
    }

    public function testAnInvalidSourceStopsTheRendering(): void
    {
        // Twig names the template and the line
        $this->expectException(RuntimeError::class);
        $this->expectExceptionMessageMatches('/"\'unsafe-inline\'" cannot be added to the "script-src" CSP directive.* in "page\\.html\\.twig" at line 1\\.$/');

        $this->createTwig(new Request(), [
            'page.html.twig' => '{{ csp_add_source("script-src", "\'unsafe-inline\'") }}',
        ])->render('page.html.twig');
    }

    public function testTheRuntimeCalledOutsideATemplate(): void
    {
        $request = new Request();
        $requestStack = new RequestStack();
        $requestStack->push($request);

        (new SecurityHeadersRuntime(new SecurityHeaders($requestStack)))->addCspSource('img-src', 'https://img.example.org');

        $this->assertSame('csp_add_source() in a template', PolicyChanges::of($request)->all()[0]->getOrigin());
    }

    /**
     * @param array<string, string> $templates
     */
    private function createTwig(Request $mainRequest, array $templates): Environment
    {
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $runtime = new SecurityHeadersRuntime(new SecurityHeaders($requestStack));

        $twig = new Environment(new ArrayLoader($templates), ['strict_variables' => true]);
        $twig->addExtension(new SecurityHeadersExtension());
        $twig->addRuntimeLoader(new FactoryRuntimeLoader([
            SecurityHeadersRuntime::class => static function () use ($runtime): SecurityHeadersRuntime {
                return $runtime;
            },
        ]));

        return $twig;
    }
}
