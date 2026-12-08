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

namespace Nelmio\SecurityBundle\Tests\ContentSecurityPolicy;

use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use Nelmio\SecurityBundle\UserAgent\UAFamilyParser\UAFamilyParser;
use Nelmio\SecurityBundle\UserAgent\UserAgentParser;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use UAParser\Parser;

class PolicyManagerTest extends TestCase
{
    private const UA_CHROME = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
    private const UA_FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0';
    private const UA_OPERA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 OPR/115.0.0.0';
    private const UA_EDGE = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0';
    private const UA_SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15';
    private const UA_MOBILE_SAFARI = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';
    private const UA_UNKNOWN = 'curl/8.5.0';

    private const DIRECTIVES = [
        'default-src' => "'self'",
        'script-src' => "'self' script.example.org",
        'child-src' => 'child.example.org',
        'base-uri' => "'none'",
        'form-action' => "'self'",
        'frame-ancestors' => "'none'",
        'manifest-src' => "'self' manifest.example.org",
        'worker-src' => 'worker.example.org',
        'plugin-types' => 'application/pdf',
        'block-all-mixed-content' => true,
        'upgrade-insecure-requests' => true,
        'report-uri' => '/csp/report',
        'report-to' => 'csp-endpoint',
    ];

    private const FULL_POLICY = "default-src 'self'; script-src 'self' script.example.org; child-src child.example.org; base-uri 'none'; "
        ."form-action 'self'; frame-ancestors 'none'; manifest-src 'self' manifest.example.org; worker-src worker.example.org; "
        .'plugin-types application/pdf; block-all-mixed-content; upgrade-insecure-requests; report-uri /csp/report; report-to csp-endpoint';

    /**
     * Directives that current browsers enforce must reach them when the policy adapts to the browser.
     *
     * @dataProvider provideBrowsersGettingTheWholePolicy
     *
     * @group legacy
     */
    public function testBrowserGetsTheWholePolicy(?string $userAgent): void
    {
        $this->assertSame(self::FULL_POLICY, $this->buildPolicy($this->createAdaptivePolicyManager(), $userAgent));
    }

    public static function provideBrowsersGettingTheWholePolicy(): array
    {
        return [
            'Safari' => [self::UA_SAFARI],
            'Mobile Safari' => [self::UA_MOBILE_SAFARI],
            'no User-Agent header' => [null],
            'Chrome' => [self::UA_CHROME],
            'Opera' => [self::UA_OPERA],
            'Edge' => [self::UA_EDGE],
            'unknown client' => [self::UA_UNKNOWN],
        ];
    }

    /**
     * @group legacy
     */
    public function testFirefoxOnlyLosesObsoleteDirectives(): void
    {
        $expected = str_replace(['plugin-types application/pdf; ', 'block-all-mixed-content; '], '', self::FULL_POLICY);

        $this->assertSame($expected, $this->buildPolicy($this->createAdaptivePolicyManager(), self::UA_FIREFOX));
    }

    /**
     * @dataProvider provideUserAgents
     *
     * @group legacy
     */
    public function testWholePolicyIsSentWhenNotAdaptive(?string $userAgent): void
    {
        // The deprecated directives are kept for the tests of the adaptive policy only
        $directives = self::DIRECTIVES;
        unset($directives['plugin-types'], $directives['block-all-mixed-content']);

        $this->assertSame(
            str_replace(['plugin-types application/pdf; ', 'block-all-mixed-content; '], '', self::FULL_POLICY),
            $this->buildPolicy(new PolicyManager(), $userAgent, $directives)
        );
    }

    public static function provideUserAgents(): array
    {
        return [[self::UA_SAFARI], [self::UA_FIREFOX], [self::UA_CHROME], [self::UA_UNKNOWN], [null]];
    }

    /**
     * @param array<string, string|true> $directives
     */
    private function buildPolicy(PolicyManager $policyManager, ?string $userAgent, array $directives = self::DIRECTIVES): string
    {
        $directiveSet = new DirectiveSet($policyManager);
        $directiveSet->setDirectives($directives);

        $request = Request::create('/');
        if (null === $userAgent) {
            $request->headers->remove('User-Agent');
        } else {
            $request->headers->set('User-Agent', $userAgent);
        }

        return $directiveSet->buildHeaderValue($request);
    }

    private function createAdaptivePolicyManager(): PolicyManager
    {
        return new PolicyManager(new UserAgentParser(new UAFamilyParser(Parser::create())));
    }
}
