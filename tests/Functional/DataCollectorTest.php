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

use Nelmio\SecurityBundle\DataCollector\NelmioSecurityDataCollector;
use Nelmio\SecurityBundle\Tests\App\Controller\ContentSecurityPolicyAttributeAction;
use Nelmio\SecurityBundle\Tests\App\ProfilerAppKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\HttpKernel\Profiler\Profile;

final class DataCollectorTest extends WebTestCase
{
    public function testTheProfilerShowsTheHeadersOfTheResponse(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/');

        $collector = $this->getCollector($client);
        $this->assertTrue($collector->isMainRequest());
        $this->assertSame('enforced+report-only', $collector->getCspMode());

        $sent = array_column($collector->getSentHeaders(), 'values', 'name');
        // As the bundle sent it, before the web debug toolbar added its own nonces
        $this->assertSame(
            ["default-src 'self'; frame-src https://www.youtube.com; img-src 'self' facebook.com flickr.com; script-src 'self' 'unsafe-inline'; report-uri /nelmio/csp/report"],
            $sent['Content-Security-Policy']
        );
        $this->assertSame(['nosniff'], $sent['X-Content-Type-Options']);
        $this->assertSame(['no-referrer, strict-origin-when-cross-origin'], $sent['Referrer-Policy']);
        $this->assertArrayHasKey('X-Content-Security-Policy', $sent);

        $states = array_column($collector->getHeaders(), 'state', 'name');
        $this->assertSame('disabled', $states['Strict-Transport-Security']);
        // No clickjacking.paths rule matches "/"
        $this->assertSame('not_sent', $states['X-Frame-Options']);
    }

    public function testThePanelAndTheToolbarRender(): void
    {
        $client = static::createClient();
        $client->enableProfiler();
        $client->request('GET', '/');
        $token = $this->getProfile($client)->getToken();
        $grade = $this->getCollector($client)->getAnalysis()['grade'];
        // Without Strict-Transport-Security nor X-Frame-Options
        $this->assertNotNull($grade);
        $this->assertStringNotContainsString('A', $grade);

        $client->request('GET', '/_profiler/'.$token.'?panel='.NelmioSecurityDataCollector::NAME);

        $this->assertResponseIsSuccessful();
        $content = (string) $client->getResponse()->getContent();
        $this->assertStringContainsString('<h2>Nelmio Security</h2>', $content);
        $this->assertStringContainsString('Headers grade (indicative)', $content);
        $this->assertStringContainsString('Indicative grade, from the headers the application sends', $content);
        $this->assertStringContainsString('<h3>Not sent by the application</h3>', $content);
        $this->assertStringContainsString('<th>Strict-Transport-Security</th>', $content);
        $this->assertStringContainsString('frame-src', $content);
        $this->assertStringContainsString('nelmio-security-source-unsafe">&#039;unsafe-inline&#039;</span>', $content);
        $this->assertStringContainsString('Configuration review', $content);

        $client->request('GET', '/_wdt/'.$token);

        $this->assertResponseIsSuccessful();
        $content = (string) $client->getResponse()->getContent();
        // The grade is indicative: it does not color the toolbar item
        $this->assertStringContainsString('sf-toolbar-block-nelmio_security sf-toolbar-status-normal', $content);
        $this->assertStringContainsString('>'.$grade.'</span>', $content);
    }

    public function testTheProfilerShowsTheViolationReports(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('POST', '/csp/report', [], [], ['CONTENT_TYPE' => 'application/csp-report'], (string) json_encode([
            'csp-report' => [
                'document-uri' => 'https://example.com/page',
                'effective-directive' => 'script-src-elem',
                'blocked-uri' => 'https://evil.example.org/script.js',
                'source-file' => 'https://example.com/page',
                'line-number' => 12,
            ],
        ]));
        $this->assertResponseStatusCodeSame(204);

        $reports = $this->getCollector($client)->getReports();
        $this->assertNotNull($reports);
        $this->assertNull($reports['error']);
        $this->assertCount(1, $reports['items']);
        $this->assertSame('script-src-elem', $reports['items'][0]['directive']);
        $this->assertSame('https://evil.example.org/script.js', $reports['items'][0]['blocked_uri']);
        $this->assertSame(12, $reports['items'][0]['line']);
        $this->assertFalse($reports['items'][0]['dismissed']);

        $client->request('GET', '/_profiler/'.$this->getProfile($client)->getToken().'?panel='.NelmioSecurityDataCollector::NAME);

        $this->assertResponseIsSuccessful();
        $this->assertStringContainsString('https://evil.example.org/script.js', (string) $client->getResponse()->getContent());
    }

    public function testTheProfilerShowsTheReportsDismissedAsNoise(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        // maxcdn.bootstrapcdn.com is dismissed by the test configuration
        $client->request('POST', '/csp/report', [], [], ['CONTENT_TYPE' => 'application/csp-report'], (string) json_encode([
            'csp-report' => [
                'document-uri' => 'https://example.com/page',
                'effective-directive' => 'style-src-elem',
                'blocked-uri' => 'https://maxcdn.bootstrapcdn.com/bootstrap.css',
            ],
        ]));

        $reports = $this->getCollector($client)->getReports();
        $this->assertNotNull($reports);
        $this->assertCount(1, $reports['items']);
        $this->assertTrue($reports['items'][0]['dismissed']);
    }

    public function testTheProfilerShowsAnUnreadableReport(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('POST', '/csp/report', [], [], [], '{');

        $reports = $this->getCollector($client)->getReports();
        $this->assertNotNull($reports);
        $this->assertSame('Content-Security-Policy Endpoint called with invalid JSON data', $reports['error']);
        $this->assertSame([], $reports['items']);
    }

    public function testOtherRequestsCarryNoReport(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/');

        $this->assertNull($this->getCollector($client)->getReports());
    }

    public function testTheProfilerShowsTheSignedCookies(): void
    {
        $client = static::createClient();
        $client->enableProfiler();
        $client->getCookieJar()->set(new Cookie('signed_name', 'tampered'));

        // The browser kit does not send a Cookie header: the collector reads it to find the dropped cookies
        $client->request('GET', '/signed-cookie', [], [], ['HTTP_COOKIE' => 'signed_name=tampered; other=value']);

        $collector = $this->getCollector($client);
        $this->assertSame(['signed_name'], $collector->getSignedCookieNames());
        $this->assertSame(['signed_name'], $collector->getRejectedCookies());
        // The signed cookie listener runs after the profiler collected the response
        $this->assertSame(['signed_name'], $collector->getIssuedCookies());
    }

    public function testTheProfilerShowsTheChangesOfThePolicy(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/csp/changes/service');

        $changes = $this->getCollector($client)->getCspChanges();
        $this->assertCount(2, $changes);
        $this->assertSame('add', $changes[0]['operation']);
        $this->assertSame('img-src', $changes[0]['directive']);
        $this->assertSame('https://img.example.org', $changes[0]['value']);
        $this->assertStringStartsWith('SecurityHeaders::addCspSource() in ', $changes[0]['origin']);
        $this->assertStringContainsString('ContentSecurityPolicyServiceAction.php:', $changes[0]['origin']);
        $this->assertSame([
            'enforce' => 'applied',
            'report' => 'Neither "img-src" nor a directive it falls back to is set: the browser already allows any source, and adding one would restrict it.',
        ], $changes[0]['outcomes']);
        $this->assertSame('set', $changes[1]['operation']);
        $this->assertSame('upgrade-insecure-requests', $changes[1]['directive']);
        $this->assertSame('', $changes[1]['value']);
        $this->assertSame(['enforce' => 'applied', 'report' => 'applied'], $changes[1]['outcomes']);

        $client->request('GET', '/_profiler/'.$this->getProfile($client)->getToken().'?panel='.NelmioSecurityDataCollector::NAME);

        $this->assertResponseIsSuccessful();
        $content = (string) $client->getResponse()->getContent();
        $this->assertStringContainsString('<h3>Changes made for this response</h3>', $content);
        $this->assertStringContainsString('<code>add img-src https://img.example.org</code>', $content);
        $this->assertStringContainsString('<code>set upgrade-insecure-requests</code>', $content);
        $this->assertStringContainsString('<span class="label status-warning">not applied</span> Neither &quot;img-src&quot; nor a directive it falls back to is set', $content);
    }

    public function testTheProfilerShowsTheChangesOfTheOtherHeaders(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/clickjacking/deny/header-changes');

        $changes = $this->getCollector($client)->getHeaderChanges();
        $this->assertSame(['Permissions-Policy', 'X-Frame-Options', 'Referrer-Policy'], array_column($changes, 'header'));
        $this->assertSame(['geolocation=()', 'ALLOW', 'same-origin'], array_column($changes, 'change'));
        $this->assertSame(['applied', 'applied', 'applied'], array_column($changes, 'outcome'));
        $this->assertStringStartsWith('SecurityHeaders::setFrameOptions() in ', $changes[1]['origin']);
        $this->assertStringContainsString('HeaderServiceAction.php:', $changes[1]['origin']);
        $this->assertStringStartsWith('The change made by SecurityHeaders::setFrameOptions() in ', (string) array_column($this->getCollector($client)->getHeaders(), 'hint', 'name')['X-Frame-Options']);

        $client->request('GET', '/_profiler/'.$this->getProfile($client)->getToken().'?panel='.NelmioSecurityDataCollector::NAME);

        $this->assertResponseIsSuccessful();
        $content = (string) $client->getResponse()->getContent();
        $this->assertStringContainsString('<h3>Changes made for this response</h3>', $content);
        $this->assertStringContainsString('<th>X-Frame-Options</th>', $content);
        $this->assertStringContainsString('<td><code>ALLOW</code></td>', $content);
        $this->assertStringContainsString('<td><code>geolocation=()</code></td>', $content);
    }

    public function testAResponseWithoutChangeShowsNone(): void
    {
        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/');

        $this->assertSame([], $this->getCollector($client)->getCspChanges());
        $this->assertSame([], $this->getCollector($client)->getHeaderChanges());
        $this->assertNotContains('csp.routes', array_column($this->getCollector($client)->getFindings(), 'id'));
    }

    public function testTheProfilerReviewsTheRouteOfTheRequest(): void
    {
        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        if (!method_exists(ControllerEvent::class, 'getAttributes')) {
            $this->markTestSkipped('Requires symfony/http-kernel 6.2 or newer.');
        }

        $client = static::createClient();
        $client->enableProfiler();

        $client->request('GET', '/csp/changes/attribute');

        $message = \sprintf('The route "csp_changes_attribute" (%s::__invoke()) relaxes the Content Security Policy: frame-src of the enforced policy now allows https://player.vimeo.com.', ContentSecurityPolicyAttributeAction::class);
        $this->assertSame($message, array_column($this->getCollector($client)->getFindings(), 'message', 'id')['csp.routes'] ?? null);

        $client->request('GET', '/_profiler/'.$this->getProfile($client)->getToken().'?panel='.NelmioSecurityDataCollector::NAME);

        $this->assertResponseIsSuccessful();
        $content = (string) $client->getResponse()->getContent();
        $this->assertStringContainsString('for this environment, and for the route of this request.', $content);
        $this->assertStringContainsString(htmlspecialchars($message, \ENT_QUOTES).'<br><span class="text-muted text-small">csp.routes</span>', $content);
    }

    /**
     * Not getKernelClass(): the test case of Symfony 5.4 keeps the first kernel class it reads for the later test classes.
     *
     * @param array<mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new ProfilerAppKernel();
    }

    private function getProfile(KernelBrowser $client): Profile
    {
        $profile = $client->getProfile();
        $this->assertInstanceOf(Profile::class, $profile);

        return $profile;
    }

    private function getCollector(KernelBrowser $client): NelmioSecurityDataCollector
    {
        $collector = $this->getProfile($client)->getCollector(NelmioSecurityDataCollector::NAME);
        $this->assertInstanceOf(NelmioSecurityDataCollector::class, $collector);

        return $collector;
    }
}
