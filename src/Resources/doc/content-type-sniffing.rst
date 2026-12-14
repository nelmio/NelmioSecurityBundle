Content Type Sniffing
=====================

What it protects against
------------------------

Browsers used to guess the type of a response from its content when they did not trust its
``Content-Type`` header. A file served as text or as an image could then run as a script, or apply as a
stylesheet, when a page loads it with ``<script src>`` or ``<link rel="stylesheet">``. An attacker who can
upload a file to your site, or control part of a response such as a JSON API that echoes a parameter,
turns it into a script running on your domain: cross-site scripting.

With ``X-Content-Type-Options: nosniff``, the browser refuses to run a script whose content type is not a
JavaScript type, and to apply a stylesheet that is not served as ``text/css``.

Configuration
-------------

Disables the content type sniffing for script and style resources. Forces the browser to only load them when they
are served with a valid content type, by sending the `X-Content-Type-Options`_ header with the ``nosniff`` value.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        content_type:
            nosniff: true

The header is not added to redirect responses, and an ``X-Content-Type-Options`` header already set on the
response is left untouched. Before 3.10, the bundle replaced it.

.. _`X-Content-Type-Options`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
