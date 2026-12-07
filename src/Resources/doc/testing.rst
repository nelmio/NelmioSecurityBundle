Testing the Security Headers
============================

What it protects against
------------------------

The assertions protect against nothing at runtime: they check, in the functional tests of your
application, that its responses carry the security headers you expect. A change of the code or of the
configuration that drops a header, or weakens it, then fails a test instead of reaching production.

Usage
-----

Add the ``SecurityHeadersAssertionsTrait`` to a test case extending ``WebTestCase``. The assertions apply
to the last response of the client:

.. code-block:: php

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

The assertions are listed below. All but ``assertCrossOriginHeaders()`` and ``assertIsIsolated()`` take an
optional failure message as last argument.

* ``assertFrameOptions(string $expected = 'DENY')``: the ``X-Frame-Options`` header;
* ``assertContentTypeOptions()``: ``X-Content-Type-Options: nosniff``;
* ``assertReferrerPolicy(array $expected = ['no-referrer', 'strict-origin-when-cross-origin'])``: the
  ``Referrer-Policy`` header;
* ``assertStrictTransportSecurity(int $maxAge = 31536000, bool $includeSubDomains = true, bool $preload = true)``:
  the ``Strict-Transport-Security`` header;
* ``assertCspHeader(?array $requiredDirectives = null, bool $reportOnly = false, array $contains = [], array $notContains = [])``:
  the ``Content-Security-Policy`` header, or its ``-Report-Only`` variant, exists, has the required
  directives, contains the given values and none of the forbidden ones;
* ``assertCrossOriginResourcePolicy(string $expected = 'same-origin')``: the
  ``Cross-Origin-Resource-Policy`` header;
* ``assertCrossOriginEmbedderPolicy(string $expected = 'require-corp')``: the
  ``Cross-Origin-Embedder-Policy`` header;
* ``assertCrossOriginOpenerPolicy(string $expected = 'same-origin')``: the ``Cross-Origin-Opener-Policy``
  header;
* ``assertCrossOriginHeaders(string $corp, string $coep, string $coop)``: the three cross-origin headers at
  once;
* ``assertIsIsolated()``: cross-origin isolation, that is CORP ``same-origin``, COEP ``require-corp`` and
  COOP ``same-origin``.

Each assertion relies on a constraint of the ``Nelmio\SecurityBundle\Test\Constraint`` namespace
(``ResponseHasFrameOptions``, ``ResponseHasContentSecurityPolicy``, etc.) that you can use directly with
``assertThat()``:

.. code-block:: php

    use Nelmio\SecurityBundle\Test\Constraint\ResponseHasCrossOriginResourcePolicy;

    static::assertThat($client->getResponse(), new ResponseHasCrossOriginResourcePolicy('same-origin'));
