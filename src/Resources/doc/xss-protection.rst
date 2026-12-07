XSS Protection (DEPRECATED)
===========================

.. caution::

    This feature is non-standard and deprecated. It is recommended to use CSP instead : https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection

What it protected against
-------------------------

Old browsers had an XSS filter that looked for script from the URL echoed in the page, a reflected
cross-site scripting attack, and blocked the page or removed the script. The ``X-XSS-Protection`` header
turned this filter on or off.

It protects against nothing today: current browsers have removed their XSS filter and ignore the header,
and the filter could itself be abused to disable the legitimate scripts of a page or to leak information
about it. To protect against cross-site scripting, use a :doc:`Content Security Policy
</content-security-policy>` that does not allow ``'unsafe-inline'`` scripts.

Configuration
-------------

Enables or disables Microsoft XSS Protection on compatible browsers.
This requires using `a non-standard X-XSS-Protection header from Microsoft`_.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        xss_protection:
            enabled: true
            mode_block: true
            report_uri: '%router.request_context.base_url%/nelmio/xss/report'

.. _`a non-standard X-XSS-Protection header from Microsoft`: http://blogs.msdn.com/b/ieinternals/archive/2011/01/31/controlling-the-internet-explorer-xss-filter-with-the-x-xss-protection-http-header.aspx
