# NelmioSecurityBundle

The NelmioSecurityBundle provides additional security features for your Symfony application:
security headers, signed cookies, HTTPS enforcement and protection against unsafe redirects.

## Installation

Require the `nelmio/security-bundle` package with Composer:

```bash
composer require nelmio/security-bundle
```

The bundle is enabled automatically by [Symfony Flex][flex]. If you don't use
Flex, enable it manually as explained [in the documentation][docs].

## Features

Each feature is opt-in and is configured under the `nelmio_security` key.
Read [the documentation][docs] for the details and the configuration of each one.

| Feature | What it does |
|---------|--------------|
| **Content Security Policy** | Sends `Content-Security-Policy` headers (enforced and/or report-only) to mitigate cross-site scripting, with nonce and hash helpers for inline scripts and styles, and an endpoint that logs violation reports. |
| **Signed Cookies** | Signs the cookies you choose so that the user cannot modify them. They are signed, not encrypted: their content stays visible to the user. |
| **Clickjacking Protection** | Adds the `X-Frame-Options` header to prevent your site from being embedded in a frame. Framing can be allowed per URL. |
| **External Redirects Detection** | Detects redirects to external hosts, which can be abused to send users to malicious sites, and lets you log, block or override them. |
| **Forced HTTPS/SSL Handling** | Redirects requests to HTTPS and sends [HSTS][hsts] headers. |
| **Flexible HTTPS/SSL Handling** | Keeps the session cookie secure while redirecting logged-in users to HTTPS, for sites that cannot force HTTPS everywhere. |
| **Disable Content Type Sniffing** | Adds `X-Content-Type-Options: nosniff` so that browsers only load scripts and styles served with the correct MIME type. |
| **Referrer Policy** | Adds the `Referrer-Policy` header to control the `Referer` sent with requests and navigations from your site. |
| **Permissions Policy** | Adds the `Permissions-Policy` header to control which browser features and APIs (camera, geolocation, etc.) can be used. |
| **Cross-Origin Isolation** | Adds the `Cross-Origin-Embedder-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` headers, per URL, with a report-only mode. |
| **XSS Protection** (deprecated) | Sets the legacy `X-XSS-Protection` header for old browsers. |

## Testing the security headers of your application

The bundle provides PHPUnit assertions to check the headers of a response. Add the
`SecurityHeadersAssertionsTrait` to a test case extending `WebTestCase`; the assertions
apply to the last response of the client:

```php
use Nelmio\SecurityBundle\Test\SecurityHeadersAssertionsTrait;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

class HomepageTest extends WebTestCase
{
    use SecurityHeadersAssertionsTrait;

    public function testHomepageHasSecurityHeaders(): void
    {
        $client = static::createClient([], ['HTTPS' => 'on']);
        $client->request('GET', '/');

        static::assertIsIsolated();
        static::assertFrameOptions('DENY');
        static::assertContentTypeOptions();
        static::assertReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin']);
        static::assertStrictTransportSecurity();
        static::assertCspHeader(['default-src', 'script-src'], false, ["'self'"], ["'unsafe-inline'"]);
    }
}
```

| Assertion | Checks |
|-----------|--------|
| `assertFrameOptions(string $expected = 'DENY')` | The `X-Frame-Options` header. |
| `assertContentTypeOptions()` | `X-Content-Type-Options: nosniff`. |
| `assertReferrerPolicy(array $expected = ['no-referrer', 'strict-origin-when-cross-origin'])` | The `Referrer-Policy` header. |
| `assertStrictTransportSecurity(int $maxAge = 31536000, bool $includeSubDomains = true, bool $preload = true)` | The `Strict-Transport-Security` header. |
| `assertCspHeader(?array $requiredDirectives = null, bool $reportOnly = false, array $contains = [], array $notContains = [])` | That the `Content-Security-Policy` header (or its `-Report-Only` variant) exists, has the required directives, contains the given values and none of the forbidden ones. |
| `assertCrossOriginResourcePolicy(string $expected = 'same-origin')` | The `Cross-Origin-Resource-Policy` header. |
| `assertCrossOriginEmbedderPolicy(string $expected = 'require-corp')` | The `Cross-Origin-Embedder-Policy` header. |
| `assertCrossOriginOpenerPolicy(string $expected = 'same-origin')` | The `Cross-Origin-Opener-Policy` header. |
| `assertCrossOriginHeaders(string $corp, string $coep, string $coop)` | The three cross-origin headers at once. |
| `assertIsIsolated()` | Cross-origin isolation: CORP `same-origin`, COEP `require-corp` and COOP `same-origin`. |

Each assertion relies on a constraint of the `Nelmio\SecurityBundle\Test\Constraint` namespace
(`ResponseHasFrameOptions`, `ResponseHasContentSecurityPolicy`, etc.) that you can use directly
with `assertThat()`:

```php
use Nelmio\SecurityBundle\Test\Constraint\ResponseHasCrossOriginResourcePolicy;

static::assertThat($client->getResponse(), new ResponseHasCrossOriginResourcePolicy('same-origin'));
```

## Upgrading

Changes are described in the [GitHub releases][releases], one entry per tag.

### From 2.11 to 2.12

The following names were deprecated in 2.12 and removed in 3.0:

| Before | After |
|--------|-------|
| `external_redirects.whitelist` option | `external_redirects.allow_list` |
| `forced_ssl.whitelist` option | `forced_ssl.allow_list` |
| `Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Event` class | `Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent` |
| `Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Events::VIOLATION_REPORT` event name | `ReportEvent::class` |

```yaml
nelmio_security:
    external_redirects:
        allow_list: # was "whitelist"
            - twitter.com
    forced_ssl:
        allow_list: # was "whitelist"
            - ^/unsecure/
```

```php
use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final class ViolationReportListener implements EventSubscriberInterface
{
    public function onViolationReport(ReportEvent $event): void
    {
        // ...
    }

    public static function getSubscribedEvents(): array
    {
        // was [Events::VIOLATION_REPORT => 'onViolationReport']
        return [ReportEvent::class => 'onViolationReport'];
    }
}
```

## License

Released under the MIT License, see [LICENSE](LICENSE).

[flex]: https://symfony.com/doc/current/setup/flex.html
[docs]: https://symfony.com/bundles/NelmioSecurityBundle/
[hsts]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
[releases]: https://github.com/nelmio/NelmioSecurityBundle/releases
