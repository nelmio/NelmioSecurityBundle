Content Security Policy: Violation Reports
==========================================

What it protects against
------------------------

Reports block nothing: they tell you what the browser blocked. Use them to:

* notice injection attempts, as the scripts and resources an attacker tries to load show up as
  violations of the :doc:`enforced policy </content-security-policy>`;
* find the resources your own pages need before you enforce a policy. The policy under the ``report``
  key is sent in the ``Content-Security-Policy-Report-Only`` header: the browser reports what it would
  block, but blocks nothing.

Browser extensions, injected scripts and browser bugs trigger many violations that have nothing to do
with your site: the filters below drop the known ones. Anyone can send a report to the endpoint, so read
the reports as hints, not as evidence.

Configuration
-------------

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
Declare the endpoints under ``reporting_endpoints`` and the bundle sends that header. The
route above receives the reports of both directives: give its path as the URL of the
endpoint, no other route or controller is needed:

.. versionadded:: 3.10

    The ``reporting_endpoints`` option, and the support of the reports of the Reporting API, were
    introduced in 3.10.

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

* An endpoint name starts with a lowercase letter or ``*``, and holds lowercase letters,
  digits, ``_``, ``-``, ``.`` or ``*``. Its URL, an absolute URL or a path, is sent as is:
  the configuration only refuses an empty URL, or one holding spaces or non-ASCII characters.
* When ``reporting_endpoints`` is set, ``report-to`` must name one of its endpoints,
  as must the ``report_to`` option of ``cross_origin_isolation``: the configuration is
  refused otherwise. Leave ``reporting_endpoints`` out if your application sends the
  ``Reporting-Endpoints`` header on its own; a response that already has this header
  keeps it.
* Browsers that support ``report-to`` ignore ``report-uri``, the others only know
  ``report-uri``. So when no ``report-uri`` is configured next to ``report-to``, the URL
  of the endpoint is also sent as ``report-uri``. Set ``report-uri`` yourself to send
  these browsers elsewhere.
* The ``Reporting-Endpoints`` header goes on every main response, redirects and responses
  that are not HTML included: ``csp.hosts``, ``csp.content_types`` and ``csp.request_matcher``
  only restrict the policy. The header is harmless where no policy names its endpoints.
* Browsers only send reports to an endpoint served over HTTPS, or from ``localhost``: they
  ignore the others, and resolve a path against the URL of the page. On a site served over
  plain HTTP, the browsers that support ``report-to`` therefore send no report at all; only
  the others still send theirs, to ``report-uri``.
* The Reporting API sends its reports as CORS requests. To an endpoint on another origin
  than the page, a subdomain included, the browser first sends a preflight ``OPTIONS``
  request, which the route above refuses: the reports are lost. Keep the endpoint on the
  origin of your pages, as a path, or allow ``POST`` requests with a ``Content-Type`` header
  from these origins on its route, e.g. with NelmioCorsBundle. The reports sent to
  ``report-uri`` are not concerned: they need no preflight.

The ``ContentSecurityPolicyController`` accepts both formats on the same route: the
single report sent to ``report-uri``, and the batches of reports the Reporting API sends
to ``report-to`` endpoints (``application/reports+json``). In a batch, only the
``csp-violation`` reports are handled; each one goes through the filters, is dispatched
as a ``ReportEvent`` and logged, with its fields renamed to the ``report-uri`` ones
(``blockedURL`` becomes ``blocked-uri``, and so on). The reports of other types, such as the
violations of the cross-origin isolation policies sent to the same endpoint, are ignored.

The endpoint is public: anyone can post reports to it. A batch is therefore read up to its first 100
CSP violations (``Report::MAX_REPORTS_PER_REQUEST``), far more than the batch of a browser holds; the
following ones are ignored. Limit the size of the request body and the rate of the requests on your web
server as you would for any public endpoint.

.. deprecated:: 3.10

    Reading a request of more than 1 MiB (``Report::MAX_BODY_LENGTH``) is deprecated: 4.0 answers it with
    a ``413`` status code, without reading it.

A report sent to ``report-uri`` is kept as the client sent it, with any field it holds, whatever its
size and structure, and all of it reaches the log context and the ``ReportEvent`` listeners. Set
``known_fields_only`` to keep the fields the specification defines only (``document-uri``, ``referrer``,
``blocked-uri``, ``effective-directive``, ``violated-directive``, ``original-policy``, ``disposition``,
``script-sample``, ``source-file``, ``status-code``, ``line-number`` and ``column-number``), when they
have the expected type, with values cut at 8192 bytes:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_endpoint:
                known_fields_only: true

.. versionadded:: 3.10

    The ``known_fields_only`` option was introduced in 3.10. Leaving it off is deprecated once a report
    holds something the option would drop or cut: 4.0 always reduces the reports this way, and only
    accepts ``true``. Setting it to ``false`` is deprecated too: leave it out to keep the reports as sent
    until 4.0. The reports of the Reporting API are always reduced, and the user agent each of them
    brings is cut the same way.

To collect the reports with a controller of your own, or the reports of the other types, see
`Using your own endpoint`_.

This part of the configuration helps to filter noise collected by this endpoint:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_endpoint:
                log_level: "notice" # One of the PSR-3 levels: emergency, alert, critical, error, warning, notice, info, debug
                log_formatter: ~    # A service implementing Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Log\LogFormatterInterface, defaults to nelmio_security.csp_report.log_formatter
                log_channel: ~      # Declare the channel to use with the logger
                filters:
                    # Filter false positive reports given a domain list
                    domains: true
                    # Filter false positive reports given a scheme list
                    schemes: true
                    # Filter false positive reports given known browser bugs and extensions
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

The ``domains`` filter drops the violations naming the hosts of browser extensions, proxies and injected
advertisements. It keeps the ones naming a host on which anyone can publish a script, such as a storage
bucket (``s3.amazonaws.com``), a code hosting service (``github.com``) or a tag manager
(``www.googletagmanager.com``): such a report may be the trace of an injection. If one of these hosts
fills your logs with reports you know to be harmless, drop them with ``dismiss``:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            report_endpoint:
                dismiss:
                    's3.amazonaws.com': '*'

.. caution::

    The filters tell noise from the content of a report, which its sender chooses. Their lists are public:
    an attacker who starts an injected script with a text the ``injected_scripts`` filter knows (``var
    lastpass_it``, ``Object.defineProperty``…), or loads it from a host the ``domains`` filter knows, has
    its report dropped. The filters keep the logs readable, they are not a detection tool: turn them off
    (``injected_scripts: false``, ``domains: false``) on the applications where the reports are watched
    for intrusions, and drop the noise you have identified with ``dismiss`` instead.

The ``browser_bugs`` filter drops the violations triggered by the extensions of Chrome, Firefox and
Safari, and by the ``view-source`` page of Firefox.

.. versionadded:: 3.10

    Dropping the violations triggered by Chrome extensions was introduced in 3.10.

.. caution::

    Since 3.10, the bundle no longer passes a user agent parser to the filter, so it keeps the false
    positives of Firefox 48 and older, released in 2016, which only the user agent tells apart.
    Passing a parser to ``BrowserBugsNoiseDetector``, and the ``nelmio_security.ua_parser.ua_php.provider``
    service, are deprecated and removed in 4.0, see :doc:`/upgrade-3.10`.

Using your own endpoint
-----------------------

A policy only names its endpoint: the browsers post their reports to the URL declared for it, whatever
handles that URL. The ``ContentSecurityPolicyController`` is one choice among three:

* Keep the controller of the bundle, and listen to the ``ReportEvent`` it dispatches to do more with each
  CSP violation, such as storing it. The filters have already dropped the noise, and the violation is
  logged as well:

  .. code-block:: php

      use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\ReportEvent;
      use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

      #[AsEventListener]
      final class CspViolationListener
      {
          public function __invoke(ReportEvent $event): void
          {
              $report = $event->getReport();
              // $report->getDirective(), $report->getUri(), $report->getData()…
          }
      }

* Send the reports to a collection service, with the absolute URL it gives you. The service must accept
  the CORS preflight requests of the browsers, as explained above. If it gives another URL for the
  reports sent to ``report-uri``, set ``report-uri`` as well:

  .. code-block:: yaml

      # config/packages/nelmio_security.yaml
      nelmio_security:
          reporting_endpoints:
              csp-endpoint: https://reports.example.com/csp
          csp:
              enforce:
                  report-to: csp-endpoint
                  report-uri: https://reports.example.com/csp-legacy
                  default-src: ['self']

* Handle the reports in a controller of your own, with the path of its route as the URL. The filters,
  the ``ReportEvent`` and the log of the bundle are then left out:

  .. code-block:: php

      use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Exception\ExceptionInterface;
      use Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Report;
      use Symfony\Component\HttpFoundation\Request;
      use Symfony\Component\HttpFoundation\Response;
      use Symfony\Component\Routing\Attribute\Route;

      final class ReportController
      {
          #[Route('/my-reports', methods: ['POST'])]
          public function __invoke(Request $request): Response
          {
              try {
                  $reports = Report::allOfTypesFromRequest($request);
              } catch (ExceptionInterface $e) {
                  return new Response('', $e->getCode()); // 400 or 411
              }

              foreach ($reports as $report) {
                  if ('csp-violation' === $report->getType()) {
                      // $report->getDirective(), $report->getUri(), $report->getData()…
                  } else {
                      // $report->getUrl(), $report->getBody()…
                  }
              }

              return new Response('', 204);
          }
      }

``Report::allFromRequest()`` reads both formats and returns the CSP violations of the request,
``Report::fromRequest()`` returns the first one only, and ``Report::fromReportingApiBody()`` creates a
report from the ``body`` of a single ``csp-violation`` report. Pass ``true`` as their second argument to
the first two to keep the known fields only, as ``known_fields_only`` does.

``Report::allOfTypesFromRequest()`` also returns the reports of the other types the Reporting API sends
to the same endpoints:

* ``coep`` and ``coop``, the violations of the :doc:`cross-origin isolation </cross-origin-isolation>`
  policies;
* ``integrity-violation``, the resources an ``Integrity-Policy`` header blocks or would block;
* ``permissions-policy-violation`` and ``potential-permissions-policy-violation``, sent for the
  ``Permissions-Policy`` header;
* ``deprecation``, ``intervention`` and ``crash``, which the browsers send to the endpoint named
  ``default``.

Its second argument lists the types to return, all of them when it is left out; a type outside this
list is refused. The reports of other types, such as ``network-error``, are ignored, and a request is
read up to its first 100 reports. ``getType()`` returns the type of a report, ``getUrl()`` the URL of
the page it comes from, and ``getBody()`` the fields of its body, under the names its specification
gives them (``blockedURL``, ``disposition``…). Only these fields are kept, when their value has the
expected type, with string values cut at 8192 bytes. A CSP violation has no body: its fields are given by
``getData()`` and its getters, which return ``null`` for the other types. It keeps its known fields only,
whatever ``known_fields_only`` says.

.. versionadded:: 3.10

    ``Report::allOfTypesFromRequest()``, ``getType()``, ``getUrl()`` and ``getBody()`` were introduced
    in 3.10.

.. _`Reporting API`: https://www.w3.org/TR/reporting-1/
