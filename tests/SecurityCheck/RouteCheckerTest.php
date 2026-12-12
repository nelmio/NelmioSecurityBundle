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

namespace Nelmio\SecurityBundle\Tests\SecurityCheck;

use Nelmio\SecurityBundle\DependencyInjection\Configuration;
use Nelmio\SecurityBundle\SecurityCheck\Finding;
use Nelmio\SecurityBundle\SecurityCheck\RouteChecker;
use Nelmio\SecurityBundle\Tests\SecurityCheck\Fixtures\DenyingController;
use Nelmio\SecurityBundle\Tests\SecurityCheck\Fixtures\RelaxingController;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;

final class RouteCheckerTest extends TestCase
{
    private const CONFIG = [
        'clickjacking' => ['paths' => ['^/.*' => 'DENY']],
        'referrer_policy' => ['enabled' => true, 'policies' => ['no-referrer', 'strict-origin-when-cross-origin']],
        'permissions_policy' => ['enabled' => true, 'policies' => ['camera' => [], 'microphone' => ['self']]],
        'csp' => [
            'enforce' => [
                'default-src' => ['self'],
                'script-src' => ['self'],
                'frame-src' => ['https://www.youtube.com'],
                'img-src' => ['self', 'https://cdn.example.org'],
            ],
        ],
    ];

    private const RELAXING = RelaxingController::class;

    /**
     * @dataProvider provideRelaxations
     *
     * @param array<string, mixed>       $config
     * @param list<array<string, mixed>> $expected
     */
    public function testRelaxations(string $method, array $config, array $expected): void
    {
        self::assertSame($expected, $this->check($config, ['page' => self::RELAXING.'::'.$method]));
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, list<array<string, mixed>>}>
     */
    public static function provideRelaxations(): iterable
    {
        $route = 'The route "page" ('.self::RELAXING.'::%s())';

        yield 'no attribute' => ['plain', self::CONFIG, []];

        yield 'a source added to a directive' => ['addSource', self::CONFIG, [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'addSource').' relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'sources the directive allowed already' => ['addKnownSource', self::CONFIG, []];

        yield 'a source added to the fallback of a directive' => ['addSource', self::withCsp(['default-src' => ['self']]), [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'addSource').' relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'a source added to a directive that allows any source' => ['addSource', self::withCsp(['script-src' => ['self']]), []];

        yield 'a source added to a policy that is not sent' => ['addSource', self::withCsp([]), []];

        yield 'risky values set' => ['unsafeEval', self::CONFIG, [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'unsafeEval').' relaxes the Content Security Policy: script-src now allows \'unsafe-eval\' https: (with \'unsafe-eval\', injected code can run strings as scripts; any attacker can serve a script from https:).',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'values that relax nothing' => ['tighten', self::CONFIG, []];

        yield 'the same relaxation in both policies' => ['addSource', self::withCsp(['default-src' => ['self']], ['default-src' => ['self']]), [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'addSource').' relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'relaxations that differ between the policies' => ['addSource', self::withCsp(['default-src' => ['self']], ['frame-src' => ['https://player.vimeo.com'], 'img-src' => ['self']]), [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'addSource').' relaxes the Content Security Policy: frame-src of the enforced policy now allows https://player.vimeo.com.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'a relaxation of the report-only policy' => ['reportOnly', self::withCsp(['default-src' => ['self']], ['default-src' => ['self']]), [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'reportOnly').' relaxes the Content Security Policy: connect-src of the report-only policy now allows https://api.example.org.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'the only policy sent is the report-only one' => ['reportOnly', self::withCsp([], ['default-src' => ['self']]), [[
            'id' => 'csp.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'reportOnly').' relaxes the Content Security Policy: connect-src of the report-only policy now allows https://api.example.org.',
            'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
        ]]];

        yield 'csp disabled' => ['unsafeEval', ['csp' => ['enabled' => false]] + self::CONFIG, []];

        yield 'an invalid attribute' => ['invalid', self::CONFIG, [[
            'id' => 'csp.routes',
            'level' => Finding::ERROR,
            'message' => \sprintf($route, 'invalid').' stops with an exception: #[ContentSecurityPolicy] on '.self::RELAXING.'::invalid(): "\'unsafe-inline\'" cannot be added to the "script-src" CSP directive: add the sources a page needs, or set the whole value of the directive to make such a change.',
            'recommendation' => 'Fix the #[ContentSecurityPolicy] attribute: the page is not served as it is.',
        ]]];

        yield 'an invalid attribute of a disabled policy' => ['invalid', ['csp' => ['enabled' => false]] + self::CONFIG, [[
            'id' => 'csp.routes',
            'level' => Finding::ERROR,
            'message' => \sprintf($route, 'invalid').' stops with an exception: #[ContentSecurityPolicy] on '.self::RELAXING.'::invalid(): "\'unsafe-inline\'" cannot be added to the "script-src" CSP directive: add the sources a page needs, or set the whole value of the directive to make such a change.',
            'recommendation' => 'Fix the #[ContentSecurityPolicy] attribute: the page is not served as it is.',
        ]]];

        yield 'SAMEORIGIN' => ['sameOrigin', self::CONFIG, [[
            'id' => 'framing.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'sameOrigin').' sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
            'recommendation' => 'Make sure the page is meant to be framed.',
        ]]];

        yield 'ALLOW without frame-ancestors' => ['allow', self::CONFIG, [[
            'id' => 'framing.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'allow').' sends no X-Frame-Options header: any site can frame it, as no enforced Content Security Policy sets frame-ancestors.',
            'recommendation' => 'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.',
        ]]];

        yield 'ALLOW with the frame-ancestors of the configuration' => ['allow', self::withCsp(['default-src' => ['self'], 'frame-ancestors' => ['none']]), [[
            'id' => 'framing.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'allow').' sends no X-Frame-Options header: frame-ancestors of the enforced policy decides which sites can frame it: none.',
            'recommendation' => 'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.',
        ]]];

        yield 'ALLOW with csp disabled' => ['allowFromPartner', ['csp' => ['enabled' => false]] + self::CONFIG, [[
            'id' => 'framing.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'allowFromPartner').' sends no X-Frame-Options header: any site can frame it, as no enforced Content Security Policy sets frame-ancestors.',
            'recommendation' => 'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.',
        ]]];

        yield 'ALLOW with the frame-ancestors of the route' => ['allowFromPartner', self::CONFIG, [[
            'id' => 'framing.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'allowFromPartner').' sends no X-Frame-Options header: frame-ancestors of the enforced policy decides which sites can frame it: \'self\' https://partner.example.org.',
            'recommendation' => 'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.',
        ]]];

        yield 'ALLOW with frame-ancestors open to any site' => ['allowFromAnySite', self::withCsp(['default-src' => ['self'], 'frame-ancestors' => ['self']]), [
            [
                'id' => 'csp.routes',
                'level' => Finding::INFO,
                'message' => \sprintf($route, 'allowFromAnySite').' relaxes the Content Security Policy: frame-ancestors now allows * (any site can frame the page).',
                'recommendation' => 'Make sure the page needs these sources, and allow them as precisely as it can.',
            ],
            [
                'id' => 'framing.routes',
                'level' => Finding::INFO,
                'message' => \sprintf($route, 'allowFromAnySite').' sends no X-Frame-Options header: any site can frame it, as frame-ancestors of the enforced policy allows *.',
                'recommendation' => 'Make sure the page is meant to be framed, and list the sites that may frame it in the frame-ancestors directive of csp.enforce, or of a #[ContentSecurityPolicy] attribute.',
            ],
        ]];

        $withoutClickjacking = self::CONFIG;
        unset($withoutClickjacking['clickjacking']);
        yield 'clickjacking not configured' => ['allow', $withoutClickjacking, []];

        yield 'a referrer policy that sends more' => ['unsafeUrl', self::CONFIG, [[
            'id' => 'referrer_policy.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'unsafeUrl').' applies the referrer policy "unsafe-url", which sends the full URL of the page to other origins, where the configuration sends only the origin.',
            'recommendation' => 'Make sure the URL of the page holds nothing private, such as a token or an identifier, before sending it to other sites.',
        ]]];

        yield 'a referrer policy that sends less' => ['noReferrer', self::CONFIG, []];

        yield 'the same referrer policy' => ['unsafeUrl', ['referrer_policy' => ['enabled' => true, 'policies' => ['no-referrer-when-downgrade']]] + self::CONFIG, []];

        yield 'referrer_policy disabled' => ['unsafeUrl', ['referrer_policy' => ['enabled' => false]] + self::CONFIG, []];

        yield 'permissions allowed to more origins' => ['camera', self::CONFIG, [[
            'id' => 'permissions_policy.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'camera').' relaxes the Permissions-Policy: camera=(self "https://meet.example.org") instead of camera=(); geolocation=(*) instead of geolocation=(self), the allowlist browsers give it.',
            'recommendation' => 'Make sure the page uses these features, and allow them only to the origins that need them.',
        ]]];

        yield 'permissions the configuration allows to any origin' => ['camera', ['permissions_policy' => ['enabled' => true, 'policies' => ['camera' => ['*'], 'geolocation' => 'default']]] + self::CONFIG, [[
            'id' => 'permissions_policy.routes',
            'level' => Finding::INFO,
            'message' => \sprintf($route, 'camera').' relaxes the Permissions-Policy: geolocation=(*) instead of geolocation=(self), the allowlist browsers give it.',
            'recommendation' => 'Make sure the page uses these features, and allow them only to the origins that need them.',
        ]]];

        yield 'permissions_policy disabled' => ['camera', ['permissions_policy' => ['enabled' => false]] + self::CONFIG, []];
    }

    public function testTheAttributesOfTheMethodComeAfterThoseOfTheClass(): void
    {
        $findings = $this->check(self::CONFIG, [
            'invokable' => DenyingController::class,
            'method' => DenyingController::class.'::deny',
        ]);

        self::assertSame([
            'framing.routes: The route "invokable" ('.DenyingController::class.'::__invoke()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
            'referrer_policy.routes: The route "invokable" ('.DenyingController::class.'::__invoke()) applies the referrer policy "unsafe-url", which sends the full URL of the page to other origins, where the configuration sends only the origin.',
            'referrer_policy.routes: The route "method" ('.DenyingController::class.'::deny()) applies the referrer policy "unsafe-url", which sends the full URL of the page to other origins, where the configuration sends only the origin.',
        ], array_map(static function (array $finding): string {
            return $finding['id'].': '.$finding['message'];
        }, $findings));
    }

    public function testTheErrorsComeFirst(): void
    {
        $findings = $this->check(self::CONFIG, [
            'relaxing' => self::RELAXING.'::addSource',
            'invalid' => self::RELAXING.'::invalid',
        ]);

        self::assertSame([Finding::ERROR, Finding::INFO], array_column($findings, 'level'));
    }

    public function testClosureControllers(): void
    {
        $routes = new RouteCollection();
        $routes->add('closure', new Route('/closure', ['_controller' => #[\Nelmio\SecurityBundle\Attribute\FrameOptions('ALLOW')]
            static function (): void {
            },
        ]));
        $routes->add('callable', new Route('/callable', ['_controller' => \Closure::fromCallable([new RelaxingController(), 'sameOrigin'])]));

        $findings = (new RouteChecker(true))->check(self::process(self::CONFIG), $routes);

        self::assertSame([
            'The route "closure" (a closure) sends no X-Frame-Options header: any site can frame it, as no enforced Content Security Policy sets frame-ancestors.',
            'The route "callable" ('.self::RELAXING.'::sameOrigin()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
        ], array_map(static function (Finding $finding): string {
            return $finding->getMessage();
        }, $findings));
    }

    public function testControllersGivenAsAnArrayOrAnObject(): void
    {
        $routes = new RouteCollection();
        $routes->add('array', new Route('/array', ['_controller' => [self::RELAXING, 'sameOrigin']]));
        $routes->add('object', new Route('/object', ['_controller' => [new RelaxingController(), 'sameOrigin']]));
        $routes->add('invokable', new Route('/invokable', ['_controller' => new DenyingController()]));

        $findings = (new RouteChecker(true))->check(self::process(['referrer_policy' => ['enabled' => false]] + self::CONFIG), $routes);

        self::assertSame([
            'The route "array" ('.self::RELAXING.'::sameOrigin()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
            'The route "object" ('.self::RELAXING.'::sameOrigin()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
            'The route "invokable" ('.DenyingController::class.'::__invoke()) sends X-Frame-Options: SAMEORIGIN, whatever the clickjacking rule of its path: the pages of the same origin can frame it.',
        ], array_map(static function (Finding $finding): string {
            return $finding->getMessage();
        }, $findings));
    }

    public function testTheControllersNotReadAreListed(): void
    {
        $routes = new RouteCollection();
        $routes->add('class', new Route('/class', ['_controller' => self::RELAXING.'::sameOrigin']));
        $routes->add('service', new Route('/service', ['_controller' => 'app.controller.page::show']));
        $routes->add('single_colon', new Route('/single-colon', ['_controller' => 'app.controller.page:show']));
        $routes->add('service_array', new Route('/service-array', ['_controller' => ['app.controller.page', 'show']]));
        $routes->add('missing_method', new Route('/missing-method', ['_controller' => self::RELAXING.'::missing']));
        $routes->add('function', new Route('/function', ['_controller' => 'phpinfo']));
        $routes->add('no_controller', new Route('/no-controller'));

        $checker = new RouteChecker(true);

        self::assertSame([
            'service' => 'app.controller.page::show',
            'single_colon' => 'app.controller.page:show',
            'service_array' => 'app.controller.page::show',
            'missing_method' => self::RELAXING.'::missing',
        ], $checker->findUnreadRoutes($routes));
        self::assertCount(1, $checker->check(self::process(self::CONFIG), $routes));
    }

    public function testNothingIsReadWhereTheAttributesDoNotApply(): void
    {
        $routes = new RouteCollection();
        $routes->add('relaxing', new Route('/relaxing', ['_controller' => self::RELAXING.'::sameOrigin']));
        $routes->add('service', new Route('/service', ['_controller' => 'app.controller.page::show']));

        $checker = new RouteChecker(false);

        self::assertSame([], $checker->check(self::process(self::CONFIG), $routes));
        self::assertSame([], $checker->findUnreadRoutes($routes));
        self::assertStringStartsWith('The routes are not reviewed: the attributes of controllers apply from PHP 8.0 and Symfony 6.2 on, and this application runs PHP ', (string) $checker->getUnsupportedReason());
        self::assertNull((new RouteChecker(true))->getUnsupportedReason());
    }

    /**
     * @param array<string, mixed>  $config
     * @param array<string, string> $controllers the controller of each route, by name
     *
     * @return list<array{id: string, level: string, message: string, recommendation: string}>
     */
    private function check(array $config, array $controllers): array
    {
        $routes = new RouteCollection();
        foreach ($controllers as $name => $controller) {
            $routes->add($name, new Route('/'.$name, ['_controller' => $controller]));
        }

        return array_map(static function (Finding $finding): array {
            return $finding->toArray();
        }, (new RouteChecker(true))->check(self::process($config), $routes));
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<mixed>
     */
    private static function process(array $config): array
    {
        return (new Processor())->processConfiguration(new Configuration(), [$config]);
    }

    /**
     * @param array<string, mixed> $enforce
     * @param array<string, mixed> $report
     *
     * @return array<string, mixed>
     */
    private static function withCsp(array $enforce, array $report = []): array
    {
        $config = self::CONFIG;
        $config['csp'] = ['enforce' => $enforce, 'report' => $report];

        return $config;
    }
}
