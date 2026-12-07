NelmioSecurityBundle
====================

The NelmioSecurityBundle provides additional security features for your Symfony application.

Installation
------------

Require the ``nelmio/security-bundle`` package in your composer.json and update
your dependencies:

.. code-block:: terminal

    $ composer require nelmio/security-bundle

The bundle should be automatically enabled by `Symfony Flex`_. If you don't use
Flex, you'll need to manually enable the bundle by adding the following line in
the ``config/bundles.php`` file of your project::

    <?php
    // config/bundles.php

    return [
        // ...
        Nelmio\SecurityBundle\NelmioSecurityBundle::class => ['all' => true],
        // ...
    ];

Features
--------

* **Content Security Policy**: Cross site scripting attacks (XSS) can be
  mitigated in modern browsers using a policy which instructs the browser never
  to execute inline scripts, or never to load content from another domain than
  the page's domain.

* **Signed Cookies**: Specify certain cookies to be signed, so that the user cannot modify
  them. Note that they will not be encrypted, but signed only. The contents will still be
  visible to the user.

* **Clickjacking Protection**: ``X-Frame-Options`` header is added to all responses to prevent your
  site from being put in a frame/iframe. You can allow framing of your site from itself or from
  anywhere on a per-URL basis.

* **External Redirects Detection**: Redirecting from your site to arbitrary URLs based on user
  input can be exploited to confuse users into clicking links that seemingly point to valid
  sites while they in fact lead to malicious content.

* **Forced HTTPS/SSL Handling**: This forces all requests to go through HTTPS. It can also
  send `HSTS`_ headers so that browsers use HTTPS even if users enter URLs without https,
  avoiding attacks on public Wi-Fi.

* **Flexible HTTPS/SSL Handling**: If you don't want to force all users to use HTTPS, you should
  at least use secure session cookies and force SSL for logged-in users. But then logged-in users
  appear logged-out when they access a non-HTTPS resource. This is not really a good solution.
  This will make the application detect logged-in users and redirect them to a secure URL,
  without making the session cookie insecure.

* **Disable Content Type Sniffing**: Require that scripts are loaded using the correct mime type.
  This disables the feature that some browsers have which uses content sniffing to determine if the response is a valid
  script file or not.

* (DEPRECATED) **XSS Protection**: Sets the legacy ``X-XSS-Protection`` header for old browsers.

* **Referrer Policy**: ``Referrer-Policy`` header is added to all responses to control the ``Referer`` header
  that is added to requests made from your site, and for navigations away from your site by browsers.

* **Permissions Policy**: ``Permissions-Policy`` header is added to control which features and APIs can be
  used in the browser.

* **Cross-Origin Isolation**: ``Cross-Origin-Embedder-Policy``, ``Cross-Origin-Opener-Policy``, and
  ``Cross-Origin-Resource-Policy`` headers enable cross-origin isolation and control how resources can be
  embedded in or accessed from other origins.

* **Configuration Check**: The ``nelmio:security:check`` command reviews the configuration against
  a baseline of security headers, and can run in a CI pipeline.

Maximum Security Configuration
------------------------------

This is the configuration that provides maximum security protection, but you
should read on the next sections for detailed recommendations:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        # signs/verifies all cookies
        signed_cookie:
            names: ['*'] # Beware: Login won't work if all cookies are signed.
        # prevents framing of the entire site
        clickjacking:
            paths:
                '^/.*': DENY
            hosts:
                - '^foo\.com$'
                - '\.example\.org$'

        # prevents redirections outside the website's domain
        external_redirects:
            abort: true
            log: true

        # prevents inline scripts, unsafe eval, external scripts/images/styles/frames, etc
        csp:
            hosts: []
            content_types: []
            enforce:
                level1_fallback: false
                report-uri: '%router.request_context.base_url%/my-csp-report'
                default-src:
                    - 'none'
                script-src:
                    - 'self'
                upgrade-insecure-requests: true # defaults to false, upgrades HTTP requests to HTTPS transport

        # disables content type sniffing for script resources
        content_type:
            nosniff: true

        # Send a full URL in the ``Referer`` header when performing a same-origin request,
        # only send the origin of the document to secure destination (HTTPS->HTTPS),
        # and send no header to a less secure destination (HTTPS->HTTP).
        # If ``strict-origin-when-cross-origin`` is not supported, use ``no-referrer`` policy,
        # no referrer information is sent along with requests.
        referrer_policy:
            enabled: true
            policies:
                - 'no-referrer'
                - 'strict-origin-when-cross-origin'

        # forces HTTPS handling, don't combine with flexible mode
        # and make sure you have SSL working on your site before enabling this
    #    forced_ssl:
    #        hsts_max_age: 2592000 # 30 days
    #        hsts_subdomains: true
    #        redirect_status_code: 302 # default, switch to 301 for permanent redirects

        # flexible HTTPS handling, read the detailed config info
        # and make sure you have SSL working on your site before enabling this
    #    flexible_ssl:
    #        cookie_name: auth
    #        unsecured_logout: false

        permissions_policy:
            enabled: true
            policies:
                # Media permissions
                camera: []
                microphone: []

                # Location and sensors
                geolocation: []
                accelerometer: []
                gyroscope: []
                magnetometer: []

                # Privacy features
                interest_cohort: []           # Disable FLoC tracking

                # Payment and authentication
                payment: ['self']
                publickey_credentials_get: ['self']

                # Display and interaction
                fullscreen: ['self']
                picture_in_picture: ['self']
                autoplay: []

        cross_origin_isolation:
            enabled: true
            paths:
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    corp: same-origin

Content Security Policy
-----------------------

Using CSP you can set a policy which modern browsers understand and will honor.
The policy contains many different directives; ``default-src``, ``script-src``,
``script-src-elem``, ``script-src-attr``, ``object-src``, ``style-src``,
``style-src-elem``, ``style-src-attr``, ``img-src``, ``media-src``, ``frame-src``,
``font-src``, ``connect-src``, ``base-uri``, ``child-src``, ``form-action``,
``frame-ancestors``, ``plugin-types``, ``block-all-mixed-content``,
``upgrade-insecure-requests``, ``report-uri``, ``report-to``, ``manifest-src``,
``worker-src``, ``prefetch-src``, ``sandbox``, ``require-trusted-types-for``,
``trusted-types``, ``fenced-frame-src``, ``webrtc``.

.. caution::

    The ``plugin-types`` and ``prefetch-src`` directives are deprecated since 3.10 and
    will be removed in 4.0: they are not part of the Content Security Policy
    specification anymore. Use ``object-src`` to restrict plugins. The
    ``unsafe-allow-redirects`` keyword is deprecated as well and will not be quoted
    anymore in 4.0.

    ``block-all-mixed-content`` is deprecated since 3.10 too and will be removed in 4.0:
    it is obsolete, browsers now block or upgrade mixed content on their own. Use
    ``upgrade-insecure-requests`` instead.

You can provide an array of directives per content type, except for ``block-all-mixed-content``
and ``upgrade-insecure-requests`` that only accept boolean values, and ``sandbox``
that accepts either a boolean or a list of tokens. Empty content
types will inherit from ``default-src``, specified content types will never inherit
from ``default-src``. Please see the `Content Security Policy 1.0`_,
`Content Security Policy 2.0`_ and `Content Security Policy 3.0`_ specifications for details.

Each directive should be a domain, URI or keyword. The keyword ``'self'`` will
allow content from the same origin as the page. If you need to allow inline
scripts or ``eval()`` you can use ``'unsafe-inline'`` and ``'unsafe-eval'``.

.. caution::

    By using ``'unsafe-inline'`` or ``'unsafe-eval'`` you're effectively
    disabling the XSS protection mechanism of CSP.

Apart from content types, the policy also accepts ``report-uri`` which should be
a URI where a browser can POST a `JSON payload`_ to whenever a policy directive
is violated. As of v3.5, a ``report-to`` directive can be included as well to configure a
reporting endpoint (see `Reporting API`_), which is intended to replace the deprecated ``report-uri`` directive.

An optional ``content_types`` key lets you restrict the Content Security Policy
headers only on some HTTP response given their content type.

Finally, an optional ``hosts`` key lets you configure which hostnames (e.g. ``foo.example.org``)
the CSP rule should be enforced on. The hostnames are compared as is, they are not regular
expressions. If the list is empty (it is by default), all hostnames will use the CSP rule.

If the ``content_types`` and ``hosts`` options don’t fit your needs, you can also configure a service implementing
``Symfony\Component\HttpFoundation\RequestMatcherInterface`` as ``request_matcher``. Then the ``content_types`` and ``hosts``
options are no longer used.

.. note::

    The headers are not added to redirect responses, and a ``Content-Security-Policy`` or
    ``Content-Security-Policy-Report-Only`` header already set on the response is left untouched.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enabled: true
            report_logger_service: logger
            request_matcher: null
            hosts: []
            content_types: []
            enforce:
                # see full description below
                level1_fallback: true
                report-uri: '%router.request_context.base_url%/my-csp-report'
                default-src: [ 'self' ]
                frame-src: [ 'https://www.youtube.com' ]
                script-src:
                    - 'self'
                    - 'unsafe-inline'
                img-src:
                    - 'self'
                    - facebook.com
                    - flickr.com
                upgrade-insecure-requests: true # defaults to false, upgrades HTTP requests to HTTPS transport
            report:
                # see full description below
                level1_fallback: true
                report-uri: '%router.request_context.base_url%/my-csp-report'
                script-src:
                    - 'self'

The above configuration would enforce the following policy:

* Default is to allow from same origin as the page
* Frames only from secure YouTube connections
* JavaScript from same origin and from inline ``<script>`` tags
* Images from same origin, ``facebook.com`` and ``flickr.com``

Any violation of the enforced policy would be posted to ``/my-csp-report``.

In addition, the configuration only reports but doesn't enforce the policy that
JavaScript may only be executed when it comes from the same server.

The bundle provides a default reporting implementation that logs violations as notices
to the default logger. It needs a route to be declared, see `Reporting`_.

(Optional) Use **report_logger_service** to log to the ``'security'`` channel:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_logger_service: monolog.logger.security

(Optional) Disable **compat_headers** to avoid sending X-Content-Security-Policy
(IE10, IE11, Firefox < 23). This will mean those browsers get no CSP instructions.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            compat_headers: false

Changing the policy for some requests
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The policy is built once from the configuration and shared by every request. To change it for some of
them, for instance to allow WebAssembly on a single page, decorate the
``nelmio_security.directive_set_builder.enforce`` service (``nelmio_security.directive_set_builder.report``
for the report-only policy):

.. code-block:: php

    namespace App\Security;

    use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;
    use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSetBuilderInterface;
    use Symfony\Component\DependencyInjection\Attribute\AsDecorator;
    use Symfony\Component\DependencyInjection\Attribute\AutowireDecorated;
    use Symfony\Component\HttpFoundation\RequestStack;

    #[AsDecorator('nelmio_security.directive_set_builder.enforce')]
    final class OcrDirectiveSetBuilder implements DirectiveSetBuilderInterface
    {
        public function __construct(
            #[AutowireDecorated]
            private DirectiveSetBuilderInterface $inner,
            private RequestStack $requestStack,
        ) {
        }

        public function buildDirectiveSet(): DirectiveSet
        {
            $directiveSet = $this->inner->buildDirectiveSet();

            if ('app_ocr' !== $this->requestStack->getMainRequest()?->attributes->get('_route')) {
                return $directiveSet;
            }

            // Change a copy: the configured policy is shared by all the requests the process handles
            $directiveSet = clone $directiveSet;
            $directiveSet->setDirective('script-src', "'self' 'wasm-unsafe-eval'");
            $directiveSet->setDirective('worker-src', "'self'");

            return $directiveSet;
        }
    }

Values are written as in the header: sources separated by spaces, keywords in single quotes. Nonces
and hashes are still added to the changed policy.

Turning the policy off
~~~~~~~~~~~~~~~~~~~~~~

The ``enabled`` option is read when the container is built, so an environment variable cannot toggle it.
When it is ``false``, the ``cspscript`` and ``cspstyle`` tags and the ``csp_nonce()`` function do not
exist either, and the templates using them no longer compile.

To stop sending the policy while keeping your templates, for instance in development, set
``request_matcher`` to a service that decides per request:

.. code-block:: php

    namespace App\Security;

    use Symfony\Component\DependencyInjection\Attribute\Autowire;
    use Symfony\Component\HttpFoundation\Request;
    use Symfony\Component\HttpFoundation\RequestMatcherInterface;

    final class CspRequestMatcher implements RequestMatcherInterface
    {
        public function __construct(
            #[Autowire(env: 'bool:APP_CSP_ENABLED')]
            private bool $enabled,
        ) {
        }

        public function matches(Request $request): bool
        {
            return $this->enabled;
        }
    }

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            request_matcher: App\Security\CspRequestMatcher

With ``APP_CSP_ENABLED=0``, no policy is sent and the templates still render. The request matcher
replaces the ``hosts`` and ``content_types`` options.

CSP Level 3 directives
~~~~~~~~~~~~~~~~~~~~~~

`Content Security Policy 3.0`_ splits ``script-src`` and ``style-src`` into more
granular directives: ``script-src-elem`` / ``style-src-elem`` govern ``<script>``
and ``<style>`` elements (and external resources), while ``script-src-attr`` /
``style-src-attr`` govern inline event handlers (``onclick="..."``) and ``style``
attributes. When a granular directive is set, browsers use it instead of the
generic one, so the bundle automatically repeats the nonces and hashes it computes
on ``script-src-elem`` and ``style-src-elem`` (never on ``-attr``, where nonces do
not apply). A granular directive whose value is identical to the directive it falls
back to is omitted from the header.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                default-src: ['self']
                script-src: ['self']
                script-src-elem: ['self', 'https://cdn.example.org']
                script-src-attr: ['none'] # no inline event handlers
                style-src-attr: ['unsafe-hashes', "'sha256-...'"] # allow a specific style attribute

The ``sandbox`` directive applies an ``<iframe>``-like sandbox to the page. Set it to
``true`` to enable all restrictions, or to a list of tokens to relax some of them:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                sandbox: ['allow-scripts', 'allow-forms', 'allow-same-origin']

.. note::

    Browsers ignore ``sandbox`` when sent in the ``Content-Security-Policy-Report-Only``
    header, so it has no effect under ``report``.

`Trusted Types`_ are configured with ``require-trusted-types-for`` and
``trusted-types``. The keywords (``script``, ``allow-duplicates``, ``none``) are quoted
automatically, the policy names are sent as is:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                require-trusted-types-for: ['script']
                trusted-types: ['default', 'my-policy', 'allow-duplicates']

When Trusted Types are enforced, prefer the ``'trusted-types-eval'`` keyword over
``'unsafe-eval'`` in ``script-src``: it only allows ``eval()`` on values that went
through a Trusted Types policy. Like the other keywords, it is quoted automatically.

The other Level 3 directives (``fenced-frame-src``, ``webrtc``, ``worker-src``,
``manifest-src``) are configured as any source list. ``report-to`` takes the name of
a single reporting endpoint, see `Reporting`_.

Browsers do not report an invalid value: they ignore it, or the whole directive. So
the configuration refuses the values these directives do not accept:

* ``sandbox``: unquoted tokens starting with ``allow-``, such as ``allow-scripts``;
* ``require-trusted-types-for``: ``script`` only;
* ``trusted-types``: policy names made of letters, digits and ``-#=_/@.%``, ``*``,
  ``none`` and ``allow-duplicates``;
* ``webrtc``: a single value, ``allow`` or ``block``.

Strict CSP
~~~~~~~~~~

Combined with the nonce support described below, ``'strict-dynamic'`` lets you
deploy a `strict CSP`_ that does not depend on host allow lists: scripts carrying
the nonce are trusted, as well as the scripts they load dynamically, and host
sources are ignored by browsers supporting Level 3.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                level1_fallback: false
                default-src: ['self']
                script-src: ['strict-dynamic']
                object-src: ['none']
                base-uri: ['none']

.. code-block:: html+twig

    <script nonce="{{ csp_nonce('script') }}" src="{{ asset('app.js') }}"></script>

Using browser adaptive directives (DEPRECATED)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. caution::

    The ``browser_adaptive`` option is deprecated since 3.10 and will be removed in 4.0.
    Browsers ignore the directives they do not support, so the full policy can be sent to
    all of them. Remove the option from your configuration, whatever its value.

    The user agent parsers of the ``Nelmio\SecurityBundle\UserAgent`` namespace, the
    ``nelmio_security.ua_parser`` and ``nelmio_security.ua_parser.ua_php`` services, and the
    argument of the ``PolicyManager`` constructor only serve this option: they are deprecated too.

The NelmioSecurityBundle can be configured to only send directives that can be
understood by the browser. This reduces noise provided via the report URI.
This is a direct port of what has been done in `Twitter SecureHeaders library`_.

Only directives that the browser never enforced are left out. Safari, the clients that are not recognized and the
requests without a ``User-Agent`` header receive the whole policy: browsers ignore the directives they do not know,
while leaving one out weakens the policy.

Use the ``enabled`` key to enable it:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                browser_adaptive:
                    enabled: true

.. caution::

    This will parse the user agent and can consume some CPU usage. You can
    specify a cached parser to avoid consuming too much CPU:

    .. code-block:: yaml

        # config/packages/nelmio_security.yaml
        nelmio_security:
            csp:
                enforce:
                    browser_adaptive:
                        enabled: true
                        parser: my_own_parser

And declare service ``my_own_parser`` based on one of the cached parser
NelmioSecurityBundle provides or your own one. For instance, using the ``PsrCacheUAFamilyParser``:

.. code-block:: xml

    <service id="my_own_parser" class="Nelmio\SecurityBundle\UserAgent\UAFamilyParser\PsrCacheUAFamilyParser">
      <argument type="service" id="app.my_cache.pool"/>
      <argument type="service" id="nelmio_security.ua_parser.ua_php"/>
      <argument>604800</argument>
    </service>

Have a look in the ``Nelmio\SecurityBundle\UserAgent\UAFamilyParser`` for these parsers.

Message digest for inline script handling
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

If you want to disable ``'unsafe-inline'`` on ``script-src`` or ``style-src``
(recommended), Nelmio Security Bundle comes out of the box with message digest
functionality. Twig is natively supported.

You can configure the algorithm used for message digest in the configuration.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            hash:
                algorithm: sha512 # default is sha256, available are sha256, sha384 and sha512
            enforce:
                # Provides compatibility with CSP level 1 (old / non-yet-compatible browsers) when using CSP level 2
                # features likes hash and nonce. It adds a 'unsafe-inline' source to a directive whenever a nonce or hash
                # is used.
                # From RFC: " If 'unsafe-inline' is not in the list of allowed style sources, or if at least one
                #             nonce-source or hash-source is present in the list of allowed style sources "
                # See https://www.w3.org/TR/CSP2/#directive-style-src and https://www.w3.org/TR/CSP2/#directive-script-src
                level1_fallback: true
                default-src: ['self']

In your Twig template use the ``cspscript`` and ``cspstyle`` tags to automatically
compute the message digest and insert it in your headers.

.. code-block:: html+twig

    {% cspscript %}
    <script>
        window.api_key = '{{ api_key }}';
    </script>
    {% endcspscript %}

    {# ... #}

    {% cspstyle %}
    <style>
        body {
            background-color: '{{ bgColor }}';
        }
    </style>
    {% endcspstyle %}

If you're not using Twig, you can use message digest with the
``ContentSecurityPolicyListener``, which is autowirable. It will automatically compute the
message digest and add it to the response CSP header::

    $listener->addScript("<script>
        window.api_key = '{{ api_key }}';
    </script>");


    $listener->addStyle("<style>
        body {
            background-color: '{{ bgColor }}';
        }
    </style>");

Nonce for inline script handling
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Content-Security-Policy specification also proposes a nonce implementation for
inlining. Nelmio Security Bundle comes out of the box with nonce functionality.
Twig is natively supported.

In your Twig template use the ``csp_nonce`` function to access the nonce for the
current request and add it to the response CSP header. If you do not request a
nonce, nonce will not be generated.

Scripts and styles get two distinct nonces: ``csp_nonce('script')`` is added to ``script-src``
and ``csp_nonce('style')`` to ``style-src``. A nonce of one kind is not accepted on the other kind
of element, so a nonce exposed in a ``<style>`` element cannot be used to run a script.

.. code-block:: html+twig

    <script nonce="{{ csp_nonce('script') }}">
        window.api_key = '{{ api_key }}';
    </script>

    {# ... #}

    <style nonce="{{ csp_nonce('style') }}">
        body {
            background-color: '{{ bgColor }}';
        }
    </style>

If you're not using Twig, you can use nonce functionality with the ``ContentSecurityPolicyListener``,
which is autowirable::

    use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;

    class MyService
    {
        public function __construct(private ContentSecurityPolicyListener $listener)
        {
        }

        public function __invoke(): string
        {
            // generates the script nonce at first time, returns the same nonce once generated
            return $this->listener->getNonce('script');
            // or
            // return $this->listener->getNonce('style');
        }
    }

``NonceGeneratorInterface`` and ``ShaComputerInterface`` are autowirable as well, should you need to
generate a nonce or a hash outside of the current response.

With Webpack Encore, add the nonce to the tags rendered by ``encore_entry_script_tags()`` and
``encore_entry_link_tags()`` from a listener on its ``RenderAssetTagEvent``:

.. code-block:: php

    namespace App\EventListener;

    use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
    use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
    use Symfony\WebpackEncoreBundle\Event\RenderAssetTagEvent;

    #[AsEventListener]
    final class EncoreNonceListener
    {
        public function __construct(private ContentSecurityPolicyListener $cspListener)
        {
        }

        public function __invoke(RenderAssetTagEvent $event): void
        {
            if ($event->isScriptTag()) {
                $event->setAttribute('nonce', $this->cspListener->getNonce('script'));
            } elseif ($event->isLinkTag()) {
                $event->setAttribute('nonce', $this->cspListener->getNonce('style'));
            }
        }
    }

All the script tags of a response get the same nonce, and all its link tags get the style nonce.

The Symfony Debug Toolbar
~~~~~~~~~~~~~~~~~~~~~~~~~

The output of ``dump()`` is made of inline scripts and styles, which any policy worth setting
blocks, leaving an unstyled dump with no working toggles. When the ``DebugBundle`` is installed and
a response carries at least one dump, the bundle therefore sends that response without a policy,
the same way the web profiler drops its own.

This only ever happens where ``data_collector.dump`` exists, which is your development environment.

Reporting
~~~~~~~~~

Browsers send a report to the ``report-uri`` each time a policy is violated. The bundle provides the
``ContentSecurityPolicyController`` to collect these reports: it filters the noise, dispatches a
``Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent`` and logs each violation.
Declare a route for it, with the path used in ``report-uri``:

.. code-block:: yaml

    # config/routes.yaml
    csp_report:
        path: /my-csp-report
        methods: [POST]
        defaults: { _controller: nelmio_security.csp_reporter_controller::indexAction }

.. note::

    The ``nelmio_security.csp_reporter_controller`` service only exists when ``csp`` is enabled. If you
    disable it in some environments, import this route only in the others, e.g. under ``when@prod``.

``report-uri`` is deprecated in favor of the ``report-to`` directive, which takes the
name of an endpoint declared in the ``Reporting-Endpoints`` header (see `Reporting API`_).
Declare the endpoints under ``reporting_endpoints`` and the bundle sends that header:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        reporting_endpoints:
            csp-endpoint: /my-csp-report
        csp:
            enforce:
                report-to: csp-endpoint
                default-src: ['self']

The above configuration sends the following headers:

.. code-block:: text

    Reporting-Endpoints: csp-endpoint="/my-csp-report"
    Content-Security-Policy: default-src 'self'; report-uri /my-csp-report; report-to csp-endpoint

* An endpoint name starts with a lowercase letter and holds lowercase letters, digits,
  ``_``, ``-``, ``.`` or ``*``. Its URL is an absolute URL or a path.
* When ``reporting_endpoints`` is set, ``report-to`` must name one of its endpoints,
  as must the ``report_to`` option of ``cross_origin_isolation``: the configuration is
  refused otherwise. Leave ``reporting_endpoints`` out if your application sends the
  ``Reporting-Endpoints`` header on its own; a response that already has this header
  keeps it.
* Browsers that support ``report-to`` ignore ``report-uri``, the others only know
  ``report-uri``. So when no ``report-uri`` is configured next to ``report-to``, the URL
  of the endpoint is also sent as ``report-uri``. Set ``report-uri`` yourself to send
  these browsers elsewhere.

The ``ContentSecurityPolicyController`` accepts both formats on the same route: the
single report sent to ``report-uri``, and the batches of reports the Reporting API sends
to ``report-to`` endpoints (``application/reports+json``). In a batch, only the
``csp-violation`` reports are handled; each one goes through the filters, is dispatched
as a ``ReportEvent`` and logged, with its fields renamed to the ``report-uri`` ones
(``blockedURL`` becomes ``blocked-uri``, and so on).

This part of the configuration helps to filter noise collected by this endpoint:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_endpoint:
                log_level: "notice" # Use the appropriate log_level
                log_formatter: ~    # Declare a service name that must implement Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\LogFormatterInterface
                log_channel: ~      # Declare the channel to use with the logger
                filters:
                    # Filter false positive reports given a domain list
                    domains: true
                    # Filter false positive reports given a scheme list
                    schemes: true
                    # Filter false positive reports given known browser bugs
                    browser_bugs: true
                    # Filter false positive reports given known injected scripts
                    injected_scripts: true
                    # You can add your custom filter rules by implementing Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\NoiseDetectorInterface
                    # and tag the service with "nelmio_security.csp_report_filter"
                dismiss:
                    # A list of key-values that should be dismissed
                    # A key is either a domain or a regular expression
                    # A value is a directive or an array of directives. The '*' wildcard is accepted
                    '/^data:/': 'script-src'
                    '/^https?:\/\/\d+\.\d+\.\d+\.\d+(:\d+)*/': '*'
                    'maxcdn.bootstrapcdn.com': '*'
                    'www.gstatic.com': ['media-src', 'img-src']

Signed Cookies
--------------

Ideally you should explicitly specify which cookies to sign. The reason for this
is simple. Cookies are sent with each request. Signatures are often longer than
the cookie values themselves, so signing everything would just needlessly slow
down your app and increase bandwidth usage for your users.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            names: [test1, test2]

However, for simplicity reasons, and to start with a high security and optimize
later, you can specify ``*`` as a cookie name to have all cookies signed automatically.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            names: ['*'] # Beware: Login won't work if all cookies are signed.

.. caution::

    Do not sign the session cookie: users can no longer log in once it is signed. This is what
    happens with ``*``, which includes it, and when you list its name explicitly (``PHPSESSID``
    by default, or the value of the ``framework.session.name`` option). If your application
    relies on the session, list the cookies to sign by name and leave the session cookie out.

Additional, optional configuration settings:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            secret: this_is_very_secret # defaults to global %secret% parameter
            hash_algo: sha512 # defaults to sha256, see ``hash_algos()`` for available algorithms

Upgrading the Hash Algorithm
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

With advancements in computational power and security research, upgrading to more secure hashing algorithms is
essential for maintaining application security. However, simply changing the `hash_algo` value could break existing
cookies. To facilitate a smooth transition, this bundle offers a `legacy_hash_algo` option. If your application
currently uses `sha-256` and you wish to upgrade to the more secure `sha3-256` algorithm, set `legacy_hash_algo`
to `sha256` and `hash_algo` to `sha3-256`.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            hash_algo: sha3-256
            legacy_hash_algo: sha256

.. caution::

    The `legacy_hash_algo` option can expose your application to downgrade attacks and should only be used temporarily
    for backward compatibility.

Clickjacking Protection
-----------------------

Most websites do not use frames and do not need to be frame-able. This is a
common attack vector for which all browsers have a solution. An extra header sent by
your site will tell the browser that it can not be displayed in a frame.
Browsers react by showing a short explanation instead of the content, or a blank page.

The valid values for the ``X-Frame-Options`` header are ``DENY`` (prevent framing
from all pages) and ``SAMEORIGIN`` (prevent framing from all pages not on the
same domain). Additionally this bundle supports the ``ALLOW`` option which
skips the creation of the header for the matched URLs, if you want to allow a
few URLs and then DENY everything else.

One more option is ``ALLOW-FROM uri``, where ``uri`` can be any origin URL, from
``example.org`` to ``https://example.org:123/sub/path``. It is `obsolete`_ and ignored
by current browsers: to specify exactly which domains can embed your site, use the
``frame-ancestors`` directive of the `Content Security Policy`_ instead.

Default configuration (deny everything):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        clickjacking:
            paths:
                '^/.*': DENY
            content_types: []
            hosts: []

Allow list configuration (deny all but a few URLs):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        clickjacking:
            paths:
                '^/iframes/': ALLOW
                '^/business/': 'ALLOW-FROM https://biz.example.org'
                '^/local/': SAMEORIGIN
                '^/.*': DENY
            content_types: []
            hosts: []

Apply to certain hosts, given as regular expressions:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        clickjacking:
            paths:
                '^/iframes/': ALLOW
                '^/.*': DENY
            content_types: []
            hosts:
                - '^foo\.com$'
                - '\.example\.org$'

You can also of course only deny a few critical URLs, while leaving the rest alone:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        clickjacking:
            paths:
                '^/message/write': DENY
            content_types: []
            hosts: []

An optional ``content_types`` key lets you restrict the ``X-Frame-Options`` header
only on some HTTP response given their content type.

The header is not added to redirect responses, and an ``X-Frame-Options`` header already
set on the response is left untouched.

.. note::

    The ``paths`` patterns are matched against the path of the request, without its query string: the query string
    is chosen by whoever builds the link to your page, and must not decide which rule applies.

External Redirects Detection
----------------------------

This feature helps you detect and prevent redirects to external sites. This can
easily happen by accident if you carelessly take query parameters as redirection target.

You can log those (it's logged at warning level) by turning on logging:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            log: true

You can abort the redirects (they are replaced by a 403 response):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true

Or you can override them, replacing the redirect's ``Location`` header by a
route name or another URL:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            # redirect to the 'home' route
            override: home
            # use this to redirect to another URL
            # override: /foo

If you want to display the URL that was blocked on the overriding page you can
specify the ``forward_as`` parameter, which defines which query parameter will
receive the URL. For example using the config below, doing a redirect to
``http://example.org/`` will be overridden to ``/external-redirect?redirUrl=http://example.org/``.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            # redirect and forward the overridden URL
            override: /external-redirect
            forward_as: redirUrl

Since it's quite common to have to redirect outside the website for legit
reasons, typically OAuth logins and such, you can allow a few domain names. All
their subdomains will be allowed as well, so you can allow your own website's
subdomains if needed.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true
            allow_list:
                - twitter.com
                - facebook.com

If you have a controller that can redirect to another host, you can also use ``ExternalRedirectResponse`` to allow the
redirect without having to configure the hosts globally. Any hosts passed to ``ExternalRedirectResponse`` are in
addition to those already configured globally.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true
            allow_list:
                - bar.com

.. code-block:: php

    use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;

    // Will be allowed even though "foo.com" is not allowed globally through the config.
    return new ExternalRedirectResponse('https://foo.com', ['foo.com', 'auth-provider.test']);

    // Will not be allowed.
    return new ExternalRedirectResponse('https://not-allowed.com', ['foo.com', 'auth-provider.test']);

    // Will be allowed because "bar.com" is allowed globally through the config.
    return new ExternalRedirectResponse('https://bar.com', ['foo.com', 'auth-provider.test']);

Forced HTTPS/SSL Handling
-------------------------

By default, this option forces your entire site to use SSL, always. It redirects
all safe requests (``GET``, ``HEAD``, etc.) reaching the site with a ``http://`` URL to the
``https://`` URL with a 302 response. Other requests, such as ``POST``, are not redirected.

The base configuration for this is the following:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl: ~

If you turn this option on, it's recommended to also set your session cookie to
be secure, and all other cookies you send for that matter. You can do the former using:

.. code-block:: yaml

    # config/packages/framework.yaml
    framework:
        session:
            cookie_secure: true

To keep a few URLs from being force-redirected to SSL you can define an allowed
list of regular expressions:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            enabled: true
            allow_list:
                - ^/unsecure/

To restrict the force-redirects to some hostnames only you can define a list of
hostnames as regular expressions:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            enabled: true
            hosts:
                - '\.example\.org$'

To change the way the redirect is done to a permanent redirect for example, you can set:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            enabled: true
            redirect_status_code: 301

Then if you want to push it further, you can enable `HTTP Strict Transport Security (HSTS)`_.
This is basically sending a header to tell the browser that your site must always
be accessed using SSL. If a user enters a ``http://`` URL, the browser will convert
it to ``https://`` automatically, and will do so before making any request, which
prevents man-in-the-middle attacks.

The header is sent once ``hsts_max_age`` is set. The browser will cache the value
for as long as the specified ``hsts_max_age`` (in seconds), and if you turn on the
``hsts_subdomains`` option, the behavior will be applied to all subdomains as well.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            hsts_max_age: 2592000 # 30 days
            hsts_subdomains: true

You can also tell the browser to add your site to the list of known HSTS sites,
by enabling ``hsts_preload``. Once your site has appeared in the preload list
shipped with browsers, new users who come to your site will already be
redirected to HTTPS URLs.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            hsts_max_age: 31536000 # 1 year
            hsts_preload: true

.. note::

    The `HSTS Preload List`_ requires a value of at least 1 year, and
    ``hsts_subdomains`` must also be enabled for preloading to work.

Your site is only added to the list once you have submitted it to the `HSTS Preload List`_.

A small word of caution: While HSTS is great for security, it means that if the
browser can not establish your SSL certificate is valid, it will not allow the
user to query your site. That just means you should be careful and renew your
certificate in due time.

.. tip::

    Check `Can I use HSTS?`_ for the full information about its support in browsers.

Flexible HTTPS/SSL Handling
---------------------------

The best way to handle SSL securely is to enable it for your entire site.

However in some cases this is not desirable, be it for caching or performance
reasons, or simply because most visitors of your site are anonymous and don't
benefit much from the added privacy and security of SSL.

If you don't want to enable SSL across the board, you need to avoid that people
on insecure networks (typically open Wi-Fi) get their session cookie stolen by
sending it non-encrypted. The way to achieve this is to set your session cookie
to be secure as such - but don't do it just yet, keep reading to the end.

.. code-block:: yaml

    # config/packages/framework.yaml
    framework:
        session:
            cookie_secure: true

If you use the remember-me functionality, you would also mark that one as secure:

.. code-block:: yaml

    # config/packages/security.yaml
    security:
        firewalls:
            somename:
                remember_me:
                    secure: true

Now if you do this, you have two problems. First, insecure pages will not be
able to use the session anymore, which can be inconvenient. Second, if a logged
in user gets to a non-HTTPS page of your site, they are seen as anonymous since
their browser will not send the session cookie. To fix this, this bundle sets a
new insecure cookie (``flexible_ssl.cookie_name``, defaults to ``auth``) once a
user logs in. That way, if any page is accessed insecurely by a logged in user,
they are redirected to the secure version of the page, and their session is then
visible to the framework.

Enabling the ``flexible_ssl`` option of the NelmioSecurityBundle will make sure
that logged-in users are always seeing secure pages, and it will make sure
their session cookie is secure, but anonymous users will still be able to have
an insecure session, if you need to use it to store non critical data like
language settings and whatnot. The remember-me cookie will also be made always
secure, even if you leave the setting to false.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        flexible_ssl:
            cookie_name: auth
            unsecured_logout: false

The ``auth`` cookie is cleared automatically when users log out.

On logout, if you would like users to be redirected to an unsecure page set
``unsecured_logout`` to true.

.. caution::

    ``flexible_ssl`` and ``forced_ssl`` can not be enabled together.

Content Type Sniffing
---------------------

Disables the content type sniffing for script and style resources. Forces the browser to only load them when they
are served with a valid content type, by sending the `X-Content-Type-Options`_ header with the ``nosniff`` value.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        content_type:
            nosniff: true

XSS Protection (DEPRECATED)
---------------------------

.. caution::

    This feature is deprecated since version 3.4 and will be removed in 4.0. The header is non-standard
    and no longer supported by current browsers: use the `Content Security Policy`_ without
    ``'unsafe-inline'`` instead.

Enables or disables the XSS filter of old browsers, by sending the non-standard `X-XSS-Protection`_ header.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        xss_protection:
            enabled: true
            mode_block: true
            report_uri: '%router.request_context.base_url%/nelmio/xss/report'

Referrer Policy
---------------

Adds ``Referrer-Policy`` header to control the ``Referer`` header that is added
to requests made from your site, and for navigations away from your site by browsers.

You can specify multiple `referrer policies`_. The order of the policies is
important. Browser will choose only the last policy they understand. For
example older browsers don't understand the ``strict-origin-when-cross-origin``
policy. A site can specify a ``no-referrer`` policy followed by a
``strict-origin-when-cross-origin`` policy: older browsers will ignore the
unknown ``strict-origin-when-cross-origin`` value and use ``no-referrer``,
while newer browsers will use ``strict-origin-when-cross-origin`` because it is
the last to be processed.

These are the valid referrer policies:

* `no-referrer <https://www.w3.org/TR/referrer-policy/#referrer-policy-no-referrer>`_
* `no-referrer-when-downgrade <https://www.w3.org/TR/referrer-policy/#referrer-policy-no-referrer-when-downgrade>`_
* `same-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-same-origin>`_
* `origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-origin>`_
* `strict-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-strict-origin>`_
* `origin-when-cross-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-origin-when-cross-origin>`_
* `strict-origin-when-cross-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-strict-origin-when-cross-origin>`_
* `unsafe-url <https://www.w3.org/TR/referrer-policy/#referrer-policy-unsafe-url>`_
* `an empty string <https://www.w3.org/TR/referrer-policy/#referrer-policy-empty-string>`_

For better security of your site please use ``no-referrer``, ``same-origin``,
``strict-origin`` or ``strict-origin-when-cross-origin``.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        referrer_policy:
            enabled: true
            policies:
                - 'no-referrer'
                - 'strict-origin-when-cross-origin'

Permissions Policy
------------------

The ``Permissions-Policy`` header allows you to control which web platform features
can be used in the browser. This helps prevent malicious third-party content from
accessing sensitive APIs like camera, microphone, or geolocation.

Basic configuration:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        permissions_policy:
            enabled: true
            policies:
                fullscreen: default           # Use the default allowlist of the fullscreen directive
                camera: []                    # Disable camera for all origins
                microphone: ['self']          # Allow microphone for same origin only
                geolocation: ['*']            # Allow geolocation for all origins
                payment: ['self', 'https://payments.example.com']

The above configuration would generate the following header:

.. code-block:: text

    Permissions-Policy: fullscreen=(self), camera=(), microphone=(self), geolocation=(*), payment=(self "https://payments.example.com")

Supported directive values:

* ``~`` or ``null`` to disable the directive entirely (default)
* ``default`` to use the default allowlist of the directive, as defined in the `permissions policy`_ specification
* ``[]`` or empty array - Disallows the feature for all origins
* ``['self']`` - Allows the feature for the same origin as the document
* ``['*']`` - Allows the feature for all origins
* ``['src']`` - Allows the feature for the same origin as the src attribute (iframe context)
* ``['https://example.com']`` - Allows the feature for specific origins (URLs must be quoted)

Common permissions policies:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        permissions_policy:
            enabled: true
            policies:
                # Media permissions
                camera: []
                microphone: []

                # Location and sensors
                geolocation: []
                accelerometer: []
                gyroscope: []
                magnetometer: []

                # Privacy features
                interest_cohort: []           # Disable FLoC tracking

                # Payment and authentication
                payment: ['self']
                publickey_credentials_get: ['self']

                # Display and interaction
                fullscreen: ['self']
                picture_in_picture: ['self']
                autoplay: []

Available directive names (automatically converted from ``snake_case`` to ``kebab-case``):

=============================  ======================
Directive                      Default allowlist
=============================  ======================
accelerometer                  self
ambient_light_sensor           self
attribution_reporting          \*
autoplay                       self
bluetooth                      self
browsing_topics                \*
camera                         self
captured_surface_control       self
compute_pressure               self
cross_origin_isolated          self
deferred_fetch                 self
deferred_fetch_minimal         \*
display_capture                self
encrypted_media                self
fullscreen                     self
gamepad                        self
geolocation                    self
gyroscope                      self
hid                            self
identity_credentials_get       self
idle_detection                 self
interest_cohort                none
language_detector              self
local_fonts                    self
magnetometer                   self
microphone                     self
midi                           self
otp_credentials                self
payment                        self
picture_in_picture             \*
publickey_credentials_create   self
publickey_credentials_get      self
screen_wake_lock               self
serial                         self
speaker_selection              self
storage_access                 \*
summarizer                     self
translator                     self
usb                            self
web_share                      self
window_management              self
xr_spatial_tracking            self
=============================  ======================

.. caution::

    Some directive names are experimental and may not be supported by all browsers.
    Using unsupported directives will generate console warnings in browsers like Chrome.

Cross-Origin Isolation
----------------------

Cross-origin isolation enables powerful web platform features like ``SharedArrayBuffer`` and
high-resolution timers by providing stronger security guarantees. The ``Cross-Origin-Embedder-Policy``,
``Cross-Origin-Opener-Policy``, and ``Cross-Origin-Resource-Policy`` headers control how your site
resources can be embedded in or accessed from other origins.

Basic configuration (permissive, does not enable isolation):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                # Permissive values for all paths (no isolation)
                '^/.*':
                    coep: unsafe-none
                    coop: unsafe-none
                    corp: same-site

Strict isolation (required for SharedArrayBuffer):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    corp: same-origin

Path-based configuration with different policies:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                # Strict isolation for admin area (enables SharedArrayBuffer)
                '^/admin':
                    coep: require-corp
                    coop: same-origin
                    corp: same-origin
                # More permissive for API endpoints
                '^/api':
                    coep: unsafe-none
                    coop: unsafe-none
                    corp: cross-origin
                # Permissive for everything else
                '^/.*':
                    coep: unsafe-none
                    coop: unsafe-none
                    corp: same-site

Report-Only mode (testing without blocking), set with ``report_only`` next to the policies of a path:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                # Test strict isolation without blocking (reports violations only)
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    report_only: true

Report violations to an endpoint, named with ``report_to``:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    report_to: coi-endpoint

Combine Report-Only with reporting endpoint (test and monitor):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        cross_origin_isolation:
            enabled: true
            paths:
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    report_only: true
                    report_to: coi-endpoint

.. note::

    ``report_to`` takes the name of an endpoint declared in the ``Reporting-Endpoints``
    header. Declare it under ``nelmio_security.reporting_endpoints`` to have the bundle
    send that header, see the `Reporting`_ section of the Content Security Policy.

The first path matching the request applies. Only the headers set for that path are sent, and
no header is added to redirect responses.

Header descriptions:

**Cross-Origin-Embedder-Policy (COEP)**

Controls whether cross-origin resources can be embedded in the page.

* ``unsafe-none`` (browser default) - No restrictions on embedding cross-origin resources
* ``require-corp`` - Cross-origin resources must have appropriate CORP headers
* ``credentialless`` - Allow cross-origin resources without credentials

**Cross-Origin-Opener-Policy (COOP)**

Controls whether a document can open cross-origin windows and prevents other origins
from opening your page in a popup.

* ``unsafe-none`` (browser default) - No restrictions
* ``same-origin-allow-popups`` - Allows opening popups to other origins
* ``same-origin`` - Strict same-origin policy for all windows
* ``noopener-allow-popups`` - Allow popups but with noopener behavior

**Cross-Origin-Resource-Policy (CORP)**

Controls which origins can load this resource.

* ``same-site`` - Only same-site requests can load the resource
* ``same-origin`` - Only same-origin requests can load the resource
* ``cross-origin`` - Any origin can load the resource

**Report-Only mode**

Both COEP and COOP support a "Report-Only" mode where violations are reported but not blocked.
This is useful for testing policies before enforcing them.

``report_only`` and ``report_to`` are set per path and apply to both COEP and COOP::

    '^/.*':
        coep: require-corp
        coop: same-origin
        report_only: true        # Uses the Cross-Origin-*-Policy-Report-Only headers
        report_to: endpoint      # Sends violations to the named endpoint

Both options are optional and can be used independently or together. They do not apply to CORP,
which has no Report-Only mode.

.. note::

    Using ``require-corp`` for COEP and ``same-origin`` for COOP enables cross-origin
    isolation, which is required for some powerful web platform features like
    ``SharedArrayBuffer``. However, this requires all embedded resources (images, scripts,
    styles) to either be same-origin or have appropriate CORP headers.

.. tip::

    Use Report-Only mode to test cross-origin isolation policies in production without
    breaking your site. Monitor the reports to identify resources that need CORP headers
    before switching to enforce mode.

Checking the Configuration
--------------------------

The ``nelmio:security:check`` command reviews the configuration of the bundle, and the one of
the session cookie, against the baseline of security headers every application should send.
It is registered when ``symfony/console`` is installed:

.. code-block:: terminal

    $ php bin/console nelmio:security:check

Each finding has an identifier, a level and a recommendation:

=============================== ======= ==============================================================
Check                           Level   Reported when
=============================== ======= ==============================================================
``hsts.missing``                warning ``forced_ssl`` is disabled, or sends no ``Strict-Transport-Security`` header
``hsts.max_age``                warning ``hsts_max_age`` is shorter than one year (31536000 seconds)
``hsts.subdomains``             info    ``hsts_subdomains`` is not set
``hsts.preload``                warning ``hsts_preload`` is set without the subdomains or a one-year ``max-age``
``nosniff.missing``             warning ``content_type.nosniff`` is not set
``framing.missing``             warning neither ``clickjacking`` nor an enforced ``frame-ancestors`` directive is set
``framing.allow_from``          warning a ``clickjacking`` path sends ``ALLOW-FROM``, which browsers ignore
``framing.unreachable_rule``    warning a ``clickjacking`` rule matching every path comes before other rules
``referrer_policy.missing``     warning ``referrer_policy`` is disabled
``referrer_policy.weak``        warning the last policy of the list is ``unsafe-url`` or ``no-referrer-when-downgrade``
``permissions_policy.missing``  warning ``permissions_policy`` is disabled
``permissions_policy.empty``    warning ``permissions_policy`` is enabled without any feature
``csp.missing``                 warning ``csp`` is disabled, or sets no directive
``csp.report_only``             info    the policy is only reported, nothing is blocked
``csp.script_src``              warning the policy sets neither ``script-src`` nor ``default-src``
``csp.unsafe_eval``             error   the policy allows ``'unsafe-eval'`` for scripts
``csp.unsafe_inline``           warning the policy allows ``'unsafe-inline'`` scripts without a nonce, a hash or ``'strict-dynamic'``
``csp.script_wildcard``         error   the policy allows scripts from ``*``, ``http:``, ``https:`` or ``data:``
``csp.object_src``              info    the policy sets neither ``object-src`` nor ``default-src``
``csp.base_uri``                info    the policy does not set ``base-uri``
``csp.default_src``             info    the policy does not set ``default-src``
``corp.missing``                warning no path of ``cross_origin_isolation`` sets ``corp``
``isolation.incomplete``        info    a path sets COEP without ``coop: same-origin``, so it is not isolated
``isolation.report_to``         warning a path uses ``report_only`` without ``report_to``
``isolation.unreachable_rule``  warning a ``cross_origin_isolation`` rule matching every path comes before other rules
``session_cookie.secure``       warning the session cookie is not ``Secure``
``session_cookie.httponly``     warning the session cookie is not ``HttpOnly``
``session_cookie.samesite``     warning the session cookie is not ``SameSite=Lax`` or ``Strict``
``session_cookie.prefix``       info    the name of the session cookie has no ``__Host-`` (or ``__Secure-``) prefix
``session_cookie.signed``       error   ``signed_cookie`` signs the session cookie
``external_redirects.missing``  info    ``external_redirects`` is not configured
``external_redirects.log_only`` info    ``external_redirects`` neither aborts nor overrides the redirects
``xss_protection.enabled``      warning ``xss_protection`` sends ``X-XSS-Protection: 1``
=============================== ======= ==============================================================

The CSP checks read ``csp.enforce``, or ``csp.report`` when nothing is enforced. The session
cookie checks run when sessions are enabled, and read the ``framework.session`` options, or
the PHP settings for the options left out.

The command reads the configuration only: it does not see a header set by the web server, a
proxy or a CDN. Skip those checks with ``--ignore``, by identifier or by group:

.. code-block:: terminal

    $ php bin/console nelmio:security:check --ignore=hsts --ignore=corp.missing

The command fails when a finding reaches the level of ``--fail-on``: ``error``, ``warning``
(the default), ``info``, or ``none`` to never fail. With ``--format=json``, the findings are
printed as JSON, for a CI pipeline or another tool.

.. _`Symfony Flex`: https://symfony.com/doc/current/setup/flex.html
.. _`HSTS`: https://datatracker.ietf.org/doc/html/rfc6797
.. _`Content Security Policy 1.0`: https://www.w3.org/TR/2012/CR-CSP-20121115/
.. _`Content Security Policy 2.0`: https://www.w3.org/TR/2015/CR-CSP2-20150721/
.. _`Content Security Policy 3.0`: https://www.w3.org/TR/CSP3/
.. _`Trusted Types`: https://www.w3.org/TR/trusted-types/
.. _`strict CSP`: https://web.dev/articles/strict-csp
.. _`JSON payload`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-uri
.. _`Twitter SecureHeaders library`: https://github.com/github/secure_headers
.. _`obsolete`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
.. _`HTTP Strict Transport Security (HSTS)`: https://datatracker.ietf.org/doc/html/rfc6797
.. _`HSTS Preload List`: https://hstspreload.org/
.. _`Can I use HSTS?`: https://caniuse.com/stricttransportsecurity
.. _`X-Content-Type-Options`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
.. _`X-XSS-Protection`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection
.. _`referrer policies`: https://www.w3.org/TR/referrer-policy/#referrer-policies
.. _`Reporting API`: https://www.w3.org/TR/reporting-1/
.. _`permissions policy`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy
