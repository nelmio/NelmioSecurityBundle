Cross-Origin Isolation
======================

What it protects against
------------------------

These headers limit what other sites can do with your pages and resources:

* ``Cross-Origin-Opener-Policy`` (COOP). A window your page opens, or the page that opened yours, keeps a
  reference to your window. Another site can use it to replace your page with a phishing copy (reverse
  tabnabbing), or to count its frames and follow its navigations, which tells it things about the user on
  your site (cross-site leaks). With ``same-origin``, the browser cuts that reference for the windows of
  other origins.
* ``Cross-Origin-Resource-Policy`` (CORP). Any site can load your images, scripts and other resources with
  tags that do not need CORS, such as ``<img>`` or ``<script>``. The response then ends up in the process
  of their page, where a Spectre-type attack can read it, and some responses, such as a script holding
  user data, leak their content when included this way. With ``same-origin`` or ``same-site``, the browser
  refuses these loads from other sites.
* ``Cross-Origin-Embedder-Policy`` (COEP). With ``require-corp``, your page can only load the resources of
  other sites that agree to it, with CORP or CORS. Combined with ``Cross-Origin-Opener-Policy:
  same-origin``, it makes your page cross-origin isolated: the browser keeps it away from the data of other
  sites, and only then gives it ``SharedArrayBuffer`` and precise timers, the features that make
  Spectre-type attacks practical.

Configuration
-------------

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

Path-based configuration with different policies (an empty ``paths`` list is refused):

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
        reporting_endpoints:
            coi-endpoint: /my-reports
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

.. versionadded:: 3.10

    The ``reporting_endpoints`` option was introduced in 3.10.

.. note::

    ``report_to`` takes the name of an endpoint declared in the ``Reporting-Endpoints``
    header. Declare it under ``nelmio_security.reporting_endpoints`` to have the bundle
    send that header, see :doc:`/csp-reporting`. Without this header, from the bundle or
    from your application, the browsers send no report.

.. caution::

    A ``report_to`` name holding a space, a quote, a backslash or a character that is not
    printable ASCII is deprecated since 3.10, and so is an empty one: 4.0 refuses them. The
    name is sent between quotes in the header, where these characters end it or make browsers
    ignore the header.

The bundle collects no ``coep`` or ``coop`` report: its ``ContentSecurityPolicyController``
only handles the CSP violations, and ignores the other reports it receives. Point the endpoint
to a controller of your own that reads them with ``Report::allOfTypesFromRequest()``, or to a
collection service, see :doc:`/csp-reporting`. These reports only exist in the Reporting API:
the browsers send them to an endpoint served over HTTPS only, and to an endpoint on another
origin after a CORS preflight request.

The first path matching the request applies. Only the headers set for that path are sent, and
no header is added to redirect responses.

A header already set on the response is left untouched, and the rule still adds its other headers: a
controller can send ``Cross-Origin-Opener-Policy: same-origin-allow-popups`` on the page that opens a
payment window. The header it sets is sent as it is, without the ``report-to`` of the rule. Before 3.10,
the rule replaced it.

.. note::

    The ``paths`` patterns are matched against the path of the request, without its query string: the query
    string is chosen by whoever builds the link to your page, and must not decide which rule applies.
    A percent-encoded character of the path is matched decoded as well, as the router reads it: ``^/admin``
    applies to ``/%61dmin``. So is the path that follows the front controller when the URL names it:
    ``^/admin`` applies to ``/index.php/admin``, and to ``/shop/admin`` when the application is installed in
    ``/shop``. A pattern written with percent-encoded characters, or with the directory (``^/shop/admin``),
    still matches. Before 3.9.1 the patterns were matched against the URL as requested, query string
    included: a pattern that relies on the query string no longer matches.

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

``report_only`` and ``report_to`` are set per path and apply to both COEP and COOP:

.. code-block:: yaml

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
