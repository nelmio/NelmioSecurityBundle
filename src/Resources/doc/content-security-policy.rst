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
``style-src``                  CSS injection, used to change what a page shows or to leak its content through selectors
``img-src``                    Injected images used to send data to another host, or to track users
``font-src``                   Fonts loaded from untrusted hosts
``media-src``                  Audio and video loaded from untrusted hosts
``connect-src``                Injected scripts sending data out with ``fetch()``, ``XMLHttpRequest``, WebSockets or ``EventSource``
``object-src``                 Plugins (``<object>``, ``<embed>``) used to run code that ``script-src`` does not cover; set it to ``'none'``
``plugin-types``               Plugins of unexpected media types
``frame-src``                  Injected frames, used to show a phishing form or a malicious page inside yours
``child-src``                  Injected frames and workers, for the browsers that do not know ``frame-src`` or ``worker-src``
``worker-src``                 Workers and service workers from untrusted sources; a malicious service worker can intercept every request of your site
``manifest-src``               A web app manifest loaded from another host, which sets the name, icons and start URL of the installed application
``prefetch-src``               Injected prefetch and prerender links sending requests to other hosts
``base-uri``                   An injected ``<base>`` element, which makes the relative URLs of the page, scripts included, point to another host
``form-action``                Injected forms, or forms whose target was changed, sending what the user types (passwords included) to another host
``frame-ancestors``            Clickjacking: other sites displaying your pages in a frame, see :doc:`/clickjacking`
``upgrade-insecure-requests``  Mixed content: the ``http://`` resources of an HTTPS page are requested over HTTPS, so they cannot be read or changed on the network
``block-all-mixed-content``    Mixed content: the ``http://`` resources of an HTTPS page are blocked
``report-uri``, ``report-to``  Nothing by themselves: browsers send the violations there, see :doc:`/csp-reporting`
=============================  =============================================================================================

``base-uri`` and ``form-action`` do not fall back to ``default-src``: set them explicitly.

A policy blocks injected scripts only as long as it does not allow ``'unsafe-inline'`` or
``'unsafe-eval'``. To keep your own inline scripts and styles working without these keywords, see
:doc:`/csp-inline-scripts`.

Configuration
-------------

Using CSP you can set a policy which modern browsers understand and will honor.
The policy contains many different directives; ``default-src``, ``script-src``,
``object-src``, ``style-src``, ``img-src``, ``media-src``, ``frame-src``,
``font-src``, ``connect-src``, ``base-uri``, ``child-src``, ``form-action``,
``frame-ancestors``, ``plugin-types``, ``block-all-mixed-content``,
``upgrade-insecure-requests``, ``report-uri``, ``manifest-src``.

You can provide an array of directives per content type, except for ``block-all-mixed-content``
and ``upgrade-insecure-requests`` that only accept boolean values. Empty content
types will inherit from ``default-src``, specified content types will never inherit
from ``default-src``. Please see the `Content Security Policy 1.0`_ and
`Content Security Policy 2.0`_ specifications for details.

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
                # only send directives supported by the browser, defaults to false
                # this is a port of https://github.com/twitter/secureheaders/blob/83a564a235c8be1a8a3901373dbc769da32f6ed7/lib/secure_headers/headers/policy_management.rb#L97
                browser_adaptive:
                    enabled: false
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
                block-all-mixed-content: true # defaults to false, blocks HTTP content over HTTPS transport
                # upgrade-insecure-requests: true # defaults to false, upgrades HTTP requests to HTTPS transport
            report:
                # see full description below
                level1_fallback: true
                # only send directives supported by the browser, defaults to false
                # this is a port of https://github.com/twitter/secureheaders/blob/83a564a235c8be1a8a3901373dbc769da32f6ed7/lib/secure_headers/headers/policy_management.rb#L97
                browser_adaptive:
                    enabled: true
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

(Optional) Disable **compat_headers** to avoid sending X-Content-Security-Policy
(IE10, IE11, Firefox < 23). This will mean those browsers get no CSP instructions.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            compat_headers: false

Using browser adaptive directives
---------------------------------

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
.. _`JSON payload`: https://developer.mozilla.org/en-US/docs/Security/CSP/Using_CSP_violation_reports#Sample_violation_report
.. _`Reporting API`: https://www.w3.org/TR/reporting-1/
.. _`Twitter SecureHeaders library`: https://github.com/twitter/secureheaders
