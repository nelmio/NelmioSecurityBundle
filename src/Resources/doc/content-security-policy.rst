Content Security Policy
=======================

What it protects against
------------------------

A Content Security Policy (CSP) tells the browser where the scripts, styles, images, frames and other
resources of a page may come from, and whether inline scripts and ``eval()`` may run.

Its main target is **cross-site scripting (XSS)**. When an attacker manages to put their own markup in one
of your pages, through a comment, a profile field or a URL parameter that is not escaped, the browser
refuses to run the script they injected, or to load it from their server. A policy is a second line of
defense: it does not replace escaping the output of your templates.

Each directive covers one kind of resource or behavior:

=============================  =============================================================================================
Directive                      Protects against
=============================  =============================================================================================
``default-src``                Resources loaded from unexpected hosts, for every ``*-src`` directive you do not set
``script-src``                 XSS: injected ``<script>`` elements, inline scripts and event handlers, ``eval()``, scripts from untrusted hosts
``script-src-elem``            Same as ``script-src``, for the ``<script>`` elements only
``script-src-attr``            XSS through injected inline event handlers (``onclick="..."``); set it to ``'none'``
``style-src``                  CSS injection, used to change what a page shows or to leak its content through selectors
``style-src-elem``             Same as ``style-src``, for the ``<style>`` and ``<link rel="stylesheet">`` elements only
``style-src-attr``             CSS injection through ``style`` attributes
``img-src``                    Injected images used to send data to another host, or to track users
``font-src``                   Fonts loaded from untrusted hosts
``media-src``                  Audio and video loaded from untrusted hosts
``connect-src``                Injected scripts sending data out with ``fetch()``, ``XMLHttpRequest``, WebSockets or ``EventSource``
``object-src``                 Plugins (``<object>``, ``<embed>``) used to run code that ``script-src`` does not cover; set it to ``'none'``
``plugin-types``               Deprecated: it left the specification, use ``object-src``
``frame-src``                  Injected frames, used to show a phishing form or a malicious page inside yours
``child-src``                  Injected frames and workers, for the browsers that do not know ``frame-src`` or ``worker-src``
``worker-src``                 Workers and service workers from untrusted sources; a malicious service worker can intercept every request of your site
``manifest-src``               A web app manifest loaded from another host, which sets the name, icons and start URL of the installed application
``prefetch-src``               Deprecated: it left the specification
``base-uri``                   An injected ``<base>`` element, which makes the relative URLs of the page, scripts included, point to another host
``form-action``                Injected forms, or forms whose target was changed, sending what the user types (passwords included) to another host
``fenced-frame-src``           Fenced frames (``<fencedframe>``) loaded from untrusted hosts
``frame-ancestors``            Clickjacking: other sites displaying your pages in a frame, see :doc:`/clickjacking`
``upgrade-insecure-requests``  Mixed content: the ``http://`` resources of an HTTPS page are requested over HTTPS, so they cannot be read or changed on the network
``block-all-mixed-content``    Deprecated: browsers now block or upgrade mixed content on their own
``sandbox``                    What an injected script can do: the page is treated like a sandboxed frame, which cannot run scripts, submit forms, open popups or reach its own origin unless allowed
``require-trusted-types-for``  DOM-based XSS: strings written to dangerous sinks such as ``innerHTML`` must go through a Trusted Types policy
``trusted-types``              DOM-based XSS: only the Trusted Types policies you name can be created
``webrtc``                     Injected scripts sending data out through WebRTC connections, which ``connect-src`` does not cover
``report-uri``, ``report-to``  Nothing by themselves: browsers send the violations there, see :doc:`/csp-reporting`
=============================  =============================================================================================

``base-uri`` and ``form-action`` do not fall back to ``default-src``: set them explicitly.

A policy that lists the hosts scripts may come from can often be bypassed through the scripts these
hosts already serve, such as JSONP endpoints or old libraries on a CDN. A `strict CSP`_, based on nonces
or hashes, does not depend on these lists, as explained below.

A policy blocks injected scripts only as long as it does not allow ``'unsafe-inline'`` or
``'unsafe-eval'``. To keep your own inline scripts and styles working without these keywords, see
:doc:`/csp-inline-scripts`.

Configuration
-------------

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

    4.0 refuses the names of these three directives: the code that sets, clears or reads one of
    them with ``DirectiveSet::setDirective()``, ``setDirectives()`` or ``getDirective()`` triggers
    the deprecation as well.

You can provide an array of directives per content type, except for ``block-all-mixed-content``
and ``upgrade-insecure-requests`` that only accept boolean values, and ``sandbox``
that accepts either a boolean or a list of tokens. Empty content
types will inherit from ``default-src``, specified content types will never inherit
from ``default-src``. Please see the `Content Security Policy 1.0`_,
`Content Security Policy 2.0`_ and `Content Security Policy 3.0`_ specifications for details.

Each directive should be a domain, URI or keyword. The keyword ``'self'`` will
allow content from the same origin as the page. If you need to allow inline
scripts or ``eval()`` you can use ``'unsafe-inline'`` and ``'unsafe-eval'``.

The keywords are quoted automatically, so you can write them with or without their single quotes:
``self``, ``none``, ``unsafe-inline``, ``unsafe-eval``, ``wasm-unsafe-eval``, ``unsafe-hashes``,
``strict-dynamic``, ``report-sample``, ``inline-speculation-rules``, ``trusted-types-eval`` and
``allow-duplicates`` (as well as the deprecated ``unsafe-allow-redirects``). Any other value is sent as is.

.. versionadded:: 3.10

    ``trusted-types-eval``, ``inline-speculation-rules`` and ``allow-duplicates`` are quoted
    automatically since 3.10. Up to 3.9, written without quotes, they were sent as host names.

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
to the default logger. It needs a route to be declared, see :doc:`/csp-reporting`.

(Optional) Use **report_logger_service** to log to the ``'security'`` channel:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_logger_service: monolog.logger.security

The policy is also sent in the ``X-Content-Security-Policy`` header (``X-Content-Security-Policy-Report-Only``
for the report-only policy), which only Internet Explorer 10 and 11, and Firefox before version 23, read. The
**compat_headers** option stops sending it when set to ``false``:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            compat_headers: false

.. caution::

    The ``compat_headers`` option is deprecated since 3.10 and will be removed in 4.0, which no longer
    sends the ``X-Content-Security-Policy`` header. Remove the option from your configuration, whatever
    its value: until 4.0 the header is sent, and current browsers ignore it.

Changing the policy of a response
---------------------------------

.. versionadded:: 3.10

    The ``#[ContentSecurityPolicy]`` attribute, the ``SecurityHeaders`` service and the
    ``csp_add_source()`` Twig function were introduced in 3.10.

The configured policy fits most pages. A page that embeds a video, shows a map or sends a form to a
payment provider needs a few more sources: add them to the policy of that page, from its controller or its
template, instead of allowing them on every page.

With an attribute on the controller, a class or a method:

.. code-block:: php

    use Nelmio\SecurityBundle\Attribute\ContentSecurityPolicy;

    final class VideoController
    {
        #[ContentSecurityPolicy(add: ['frame-src' => 'https://player.vimeo.com'])]
        public function show(Video $video): Response
        {
            // ...
        }
    }

With the ``Nelmio\SecurityBundle\SecurityHeaders`` service, when the sources depend on the request:

.. code-block:: php

    use Nelmio\SecurityBundle\SecurityHeaders;

    public function show(Video $video, SecurityHeaders $securityHeaders): Response
    {
        $securityHeaders->addCspSource('frame-src', $video->getPlayerOrigin());

        // ...
    }

Or from the template that loads the resource, which keeps the source next to the markup that needs it:

.. code-block:: twig

    {{ csp_add_source('frame-src', 'https://player.vimeo.com') }}
    <iframe src="https://player.vimeo.com/video/{{ video.id }}"></iframe>

Each of them takes a source or a list of sources: ``add: ['img-src' => ['https://tiles.example.org',
'https://cdn.example.org']]``. The attribute repeats, and one on the class applies to all its actions.
The changes are applied in the order they are made: the attributes of the class, those of the method, then
the calls of the controller and of the templates.

.. note::

    Symfony reads the attributes of controllers from 6.2 on. On Symfony 5.4 to 6.1, a controller carrying
    the attribute throws a ``LogicException``, instead of getting another policy than its code shows: call
    the service instead. PHP 7.4 reads attributes as comments, and ignores them.

The service and the Twig function exist whether ``csp`` is enabled or not: without a policy, the changes
are not applied, and the profiler says so.

.. tip::

    The ``nelmio:security:check`` command lists the routes whose attributes relax the policy, so that
    these changes can be reviewed in one place. See :doc:`/security-check`.

Adding sources
~~~~~~~~~~~~~~

An addition only allows more: it never blocks what the configured policy allows.

* When the directive is set, the sources are added to it.
* When it is not, it is created from the directive it falls back to, with the sources added: the page
  keeps what the fallback allowed. With ``default-src 'self'`` alone, adding
  ``https://player.vimeo.com`` to ``frame-src`` sends ``frame-src 'self' https://player.vimeo.com``.
* When neither the directive nor one it falls back to is set, the browser already allows any source, and
  the addition is not applied: it would block the others. ``base-uri``, ``form-action`` and
  ``frame-ancestors`` fall back to no other directive.
* ``'none'`` is removed from the directive, and a source it already holds is not repeated.

The browser reads the most specific directive: with ``script-src-elem`` configured, ``<script>`` elements
no longer read ``script-src``, and a source added to ``script-src`` does not allow them. Add it to
``script-src-elem``.

An addition is meant to allow the origins a page needs, not to weaken its policy. ``add`` refuses:

* the ``'unsafe-inline'``, ``'unsafe-eval'``, ``'unsafe-hashes'``, ``'strict-dynamic'`` and ``'none'``
  keywords, which change the meaning of the whole directive;
* nonces: use the nonce of the response, with ``csp_nonce()`` or the ``getCspNonce()`` method of the
  service, see :doc:`/csp-inline-scripts`;
* ``*``, and the sources with ``*`` as host, such as ``https://*``. A subdomain wildcard, such as
  ``https://*.example.org``, is accepted;
* the ``http:``, ``https:``, ``ws:`` and ``wss:`` schemes without a host, which allow any host;
* ``data:`` in ``default-src``, ``script-src``, ``script-src-elem`` and ``script-src-attr``, where an
  injected ``<script src="data:...">`` would run.

An invalid change throws an ``InvalidArgumentException`` when it is made. For an attribute, the message
names the controller; for the Twig function, the template.

Setting a directive
~~~~~~~~~~~~~~~~~~~

To replace the whole value of a directive, including with a value ``add`` refuses, set it:

.. code-block:: php

    #[ContentSecurityPolicy(set: ['script-src' => "'self' 'wasm-unsafe-eval'", 'worker-src' => "'self'"])]
    public function ocr(): Response
    {
        // ...
    }

    public function show(SecurityHeaders $securityHeaders): Response
    {
        $securityHeaders->setCspDirective('script-src', ["'self'", "'wasm-unsafe-eval'"]);
        $securityHeaders->setCspDirective('upgrade-insecure-requests', true);

        // ...
    }

Values are written as in the configuration: sources separated by spaces or in a list, keywords in single
quotes, and ``true`` for a directive that takes no value. Nonces and hashes are still added to the changed
policy. The Twig function only adds sources: replacing a directive is a decision to make in the controller,
where it is reviewed as a change of the configuration would be.

.. caution::

    A ``;`` in a value starts another directive, and a ``,`` another policy: both are refused, in an
    addition as in a value set. When a source is built from data you do not control, such as the host of a
    tenant, check that it is a host before adding it.

The enforced and report-only policies
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A change applies to both policies. To change one of them only, pass ``policy: 'enforce'`` or
``policy: 'report'`` to the attribute, or ``'enforce'`` or ``'report'`` as the last argument of the
methods and of the Twig function:

.. code-block:: twig

    {{ csp_add_source('img-src', 'https://tiles.example.org', 'report') }}

A policy with no directive configured is not sent, and a change does not create it.

When a change is not applied
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The :doc:`profiler </web-profiler>` lists the changes made for each response, where they come from, and
why one was not applied:

* the response is a redirect, the ``hosts``, ``content_types`` or ``request_matcher`` options leave it
  out, or it carries the output of ``dump()``: no policy is sent;
* the response already carries a ``Content-Security-Policy`` or ``Content-Security-Policy-Report-Only``
  header, which the bundle leaves untouched;
* the addition would block sources the browser allows, as above.

A change goes to the response of the page: a fragment rendered with ``render()`` changes the policy of the
page that renders it. A fragment the browser or a proxy loads with a request of its own (ESI behind a
reverse proxy, hinclude, Turbo Frames, Live Components) gets a response of its own, whose policy the page
does not read: make the change in the page that holds the fragment.

The policy is built with the headers of the response. A change made later, from a template streamed after
the headers are sent or from the callback of a ``StreamedResponse``, would be lost: it throws a
``LogicException``.

Changing the policy outside the controller
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The attribute, the service and the Twig function change the policy of the page that calls them. To change
the policy of pages whose controllers and templates you do not change, such as the routes of another
bundle, decorate the ``nelmio_security.directive_set_builder.enforce`` service
(``nelmio_security.directive_set_builder.report`` for the report-only policy). The policy it returns is
shared by every request. The example below uses the attributes of Symfony 6.3 and later, on PHP 8; with
older versions, declare the decorator in your service configuration instead:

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

.. note::

    In 4.0, ``buildDirectiveSet()`` returns a copy of the configured policy at each call. A decorator
    that changes a copy, as above, works the same in both versions. A change made to the object it
    returns without copying it, to alter the policy of every request, is lost in 4.0: make it in a
    decorator, at each call.

.. caution::

    A ``;`` in a value starts another directive, and a ``,`` another policy. When a value is built from
    data you do not control, such as the host of a tenant, check that it is a host before adding it:
    it could otherwise bring directives of its own. Passing a value that holds a ``;``, a ``,`` or a line
    break to ``setDirective()`` is deprecated, and 4.0 refuses it.

Turning the policy off
----------------------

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
----------------------

.. versionadded:: 3.10

    The ``script-src-elem``, ``script-src-attr``, ``style-src-elem``, ``style-src-attr``, ``sandbox``,
    ``require-trusted-types-for``, ``trusted-types``, ``fenced-frame-src`` and ``webrtc`` directives were
    introduced in 3.10.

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

The other Level 3 directives (``fenced-frame-src``, ``worker-src``, ``manifest-src``) are
configured as any source list. ``webrtc`` takes a single keyword, ``allow`` or ``block``,
quoted automatically:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            enforce:
                webrtc: ['block'] # sends webrtc 'block'

``report-to`` takes the name of a single reporting endpoint, see :doc:`/csp-reporting`.

.. caution::

    Setting a directive that takes a value to ``true``, such as ``report-to: true`` in the
    configuration or ``setDirective('script-src', true)``, is deprecated since 3.10: the directive
    is sent without a value, as in 3.9, and 4.0 refuses it. Give it a value, or ``'none'`` for a
    source list that allows nothing. ``sandbox: true`` and the directives that take no value are
    not concerned.

Browsers do not report an invalid value: they ignore it, or the whole directive. So
the configuration refuses the values these directives do not accept:

* ``sandbox``: unquoted tokens starting with ``allow-``, such as ``allow-scripts``;
* ``require-trusted-types-for``: ``script`` only;
* ``trusted-types``: policy names made of letters, digits and ``-#=_/@.%``, ``*``,
  ``none`` and ``allow-duplicates``;
* ``webrtc``: a single value, ``allow`` or ``block``.

Strict CSP
----------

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
----------------------------------------------

.. caution::

    The ``browser_adaptive`` option is deprecated since 3.10 and will be removed in 4.0.
    Browsers ignore the directives they do not support, so the full policy can be sent to
    all of them. Remove the option from your configuration, whatever its value.

    The user agent parsers of the ``Nelmio\SecurityBundle\UserAgent`` namespace, the
    ``nelmio_security.ua_parser`` and ``nelmio_security.ua_parser.ua_php`` services, the
    ``PolicyManager`` class and the ``nelmio_security.policy_manager`` service only serve this
    option: they are deprecated too. Passing a policy manager to ``DirectiveSet`` or
    ``ConfigurationDirectiveSetBuilder`` is deprecated: leave it out, as in
    ``DirectiveSet::fromConfig($config, $kind)``.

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

.. _`Content Security Policy 1.0`: https://www.w3.org/TR/2012/CR-CSP-20121115/
.. _`Content Security Policy 2.0`: https://www.w3.org/TR/2015/CR-CSP2-20150721/
.. _`Content Security Policy 3.0`: https://www.w3.org/TR/CSP3/
.. _`Trusted Types`: https://www.w3.org/TR/trusted-types/
.. _`strict CSP`: https://web.dev/articles/strict-csp
.. _`JSON payload`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-uri
.. _`Twitter SecureHeaders library`: https://github.com/github/secure_headers
.. _`Reporting API`: https://www.w3.org/TR/reporting-1/
