XSS Protection (DEPRECATED)
===========================

.. caution::

    This feature is deprecated since version 3.4 and will be removed in 4.0. The header is non-standard
    and no longer supported by current browsers: use the :doc:`Content Security Policy </content-security-policy>` without
    ``'unsafe-inline'`` instead.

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

Enables or disables the XSS filter of old browsers, by sending the non-standard `X-XSS-Protection`_ header.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        xss_protection:
            enabled: true
            mode_block: true
            report_uri: '%router.request_context.base_url%/nelmio/xss/report'

.. _`X-XSS-Protection`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection
