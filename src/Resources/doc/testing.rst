Testing the Security Headers
============================

What it protects against
------------------------

A security header can disappear without anyone noticing: a configuration change, a listener of your own
that replaces the response, or a route left out of a path rule. The browser then silently loses the
protection, and nothing fails. The bundle provides PHPUnit assertions that check the headers of your
responses in your functional tests, so that such a change breaks the build.

Usage
-----

Add the ``SecurityHeadersAssertionsTrait`` to a test case extending ``WebTestCase``. The assertions apply
to the last response of the client:

.. code-block:: php

    namespace App\Tests;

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

Available Assertions
--------------------

``assertFrameOptions(string $expected = 'DENY')``
    The ``X-Frame-Options`` header.

``assertContentTypeOptions()``
    ``X-Content-Type-Options: nosniff``.

``assertReferrerPolicy(array $expected = ['no-referrer', 'strict-origin-when-cross-origin'])``
    The ``Referrer-Policy`` header.

``assertStrictTransportSecurity(int $maxAge = 31536000, bool $includeSubDomains = true, bool $preload = true)``
    The ``Strict-Transport-Security`` header. ``max-age`` has to be exactly ``$maxAge``;
    ``includeSubDomains`` and ``preload`` are only looked for when their argument is ``true``.

``assertCspHeader(?array $requiredDirectives = null, bool $reportOnly = false, array $contains = [], array $notContains = [])``
    That the ``Content-Security-Policy`` header, or ``Content-Security-Policy-Report-Only`` when
    ``$reportOnly`` is ``true``, exists, has the required directives, contains the given values and none
    of the forbidden ones.

    A directive is required by its name: ``script-src`` is not satisfied by ``script-src-elem``. A
    required value is one whole value of any directive: ``https://example.com`` is not satisfied by
    ``https://example.com.evil.test``, and ``"script-src 'self'"`` is never found. A forbidden value
    is searched anywhere in the header, so ``http://`` forbids every source that starts with it.

.. versionchanged:: 3.10

    ``assertCspHeader()`` and ``assertStrictTransportSecurity()`` compare whole directive names and
    values since 3.10. Before, they looked for substrings of the header, so a test could pass on a
    header that did not hold what it required.

``assertCrossOriginResourcePolicy(string $expected = 'same-origin')``
    The ``Cross-Origin-Resource-Policy`` header.

``assertCrossOriginEmbedderPolicy(string $expected = 'require-corp')``
    The ``Cross-Origin-Embedder-Policy`` header.

``assertCrossOriginOpenerPolicy(string $expected = 'same-origin')``
    The ``Cross-Origin-Opener-Policy`` header.

``assertCrossOriginHeaders(string $corp, string $coep, string $coop)``
    The three cross-origin headers at once.

``assertIsIsolated()``
    Cross-origin isolation: ``Cross-Origin-Resource-Policy: same-origin``,
    ``Cross-Origin-Embedder-Policy: require-corp`` and ``Cross-Origin-Opener-Policy: same-origin``.

Except for ``assertCrossOriginHeaders()`` and ``assertIsIsolated()``, each assertion takes an optional
failure message as last argument.

Using the Constraints Directly
------------------------------

Each assertion relies on a constraint of the ``Nelmio\SecurityBundle\Test\Constraint`` namespace
(``ResponseHasFrameOptions``, ``ResponseHasContentSecurityPolicy``, etc.), which you can use with
``assertThat()``, for instance on a response you built yourself:

.. code-block:: php

    use Nelmio\SecurityBundle\Test\Constraint\ResponseHasCrossOriginResourcePolicy;

    static::assertThat($client->getResponse(), new ResponseHasCrossOriginResourcePolicy('same-origin'));
