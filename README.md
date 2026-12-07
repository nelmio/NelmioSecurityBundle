# NelmioSecurityBundle

The NelmioSecurityBundle provides additional security features for your Symfony application:
security headers, signed cookies, HTTPS enforcement and protection against unsafe redirects.

## Installation

The bundle requires PHP 7.4 or newer and Symfony 5.4, 6.3, 6.4, 7.x or 8.x.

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
| **Reporting Endpoints** | Adds the `Reporting-Endpoints` header, which names where browsers send the reports of the Content Security Policy and of cross-origin isolation. |
| **Web Profiler Panel** | Shows in the Symfony profiler the security headers of each response, its Content Security Policy, the signed cookies and the violation reports. |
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

## Checking the configuration

When `symfony/console` is installed, the `nelmio:security:check` command reviews the
configuration of the bundle and of the session cookie against the baseline of security
headers: HSTS, `nosniff`, framing, `Referrer-Policy`, `Permissions-Policy`, Content Security
Policy, `Cross-Origin-Resource-Policy` and the attributes of the session cookie.

```bash
php bin/console nelmio:security:check
```

It reads the configuration only. Skip with `--ignore` the checks of the headers that the web
server, a proxy or a CDN sets. The command fails on warnings by default, so it can run in a CI
pipeline. [The documentation][docs] lists the checks and the options.

## Upgrading

[The documentation][docs] has a page for each upgrade, from 3.9 to 3.10 onwards: see
[Upgrading from 3.9 to 3.10](src/Resources/doc/upgrade-3.10.rst). The changes of each tag are described
in the [GitHub releases][releases].

## License

Released under the MIT License, see [LICENSE](LICENSE).

[flex]: https://symfony.com/doc/current/setup/flex.html
[docs]: https://symfony.com/bundles/NelmioSecurityBundle/
[hsts]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
[releases]: https://github.com/nelmio/NelmioSecurityBundle/releases
