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

Reporting
---------

Using the ``report-uri`` you can easily collect violation using the ``ContentSecurityPolicyController``.
Here's an configuration example using ``routes.yaml``:

.. code-block:: yaml

    # config/routes.yaml
    csp_report:
        path: /my-csp-report
        methods: [POST]
        defaults: { _controller: nelmio_security.csp_reporter_controller::indexAction }

.. note::

    The ``nelmio_security.csp_reporter_controller`` service only exists when ``csp`` is enabled. If you
    disable it in some environments, import this route only in the others, e.g. under ``when@prod``.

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
                    # Filter false positive reports given known browser bugs
                    browser_bugs: true
                    # Filter false positive reports given known injected scripts
                    injected_scripts: true
                    # You can add you custom filter rules by implementing Nelmio\SecurityBundle\ContentSecurityPolicy\Violation\Filter\NoiseDetectorInterface
                    # and tag the service with "nelmio_security.csp_report_filter"
                dismiss:
                    # A list of key-values that should be dismissed
                    # A key is either a domain or a regular expression
                    # A value is a source or an array of source. The '*' wilcard is accepted
                    '/^data:/': 'script-src'
                    '/^https?:\/\/\d+\.\d+\.\d+\.\d+(:\d+)*/': '*'
                    'maxcdn.bootstrapcdn.com': '*'
                    'www.gstatic.com': ['media-src', 'img-src']
