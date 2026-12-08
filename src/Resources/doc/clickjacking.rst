Clickjacking Protection
=======================

What it protects against
------------------------

In a clickjacking attack, also called UI redressing, another site loads one of your pages in a frame,
makes the frame transparent or hides most of it, and places it over its own content. The user thinks they
click on the attacker's page, but they click on a button of your page, where they are logged in: they
confirm a purchase, change a setting, delete their account, or grant a permission.

The ``X-Frame-Options`` header tells the browser whether your page may be displayed in a frame:

==============  ===================================================================================
Value           Effect
==============  ===================================================================================
``DENY``        No site can display the page in a frame, yours included
``SAMEORIGIN``  Only pages of the same origin can display it in a frame; other sites cannot
``ALLOW-FROM``  Current browsers ignore it: any site can display the page in a frame (deprecated)
``ALLOW``       No header is sent: any site can display the page in a frame, and nothing protects it
==============  ===================================================================================

The ``frame-ancestors`` directive of the :doc:`Content Security Policy </content-security-policy>` gives the
same protection, and lets you list the sites allowed to display your pages in a frame.

Configuration
-------------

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
``frame-ancestors`` directive of the :doc:`Content Security Policy </content-security-policy>` instead.

.. caution::

    ``ALLOW-FROM`` is deprecated since 3.10, and 4.0 no longer accepts it. Browsers ignore the header
    then, so any site can display these pages in a frame. Set these paths to ``ALLOW``, and list the
    sites allowed to frame them in ``frame-ancestors``.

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

.. caution::

    A host pattern matches anywhere in the host name unless you anchor it: ``example\.org`` also matches
    ``example.org.attacker.test``. Start it with ``^`` or ``\.`` and end it with ``$``, and escape the dots.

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
    A percent-encoded character of the path is matched decoded as well, as the router reads it: ``^/admin``
    applies to ``/%61dmin``. So is the path that follows the front controller when the URL names it:
    ``^/admin`` applies to ``/index.php/admin``, and to ``/shop/admin`` when the application is installed in
    ``/shop``. A pattern written with percent-encoded characters, or with the directory (``^/shop/admin``),
    still matches. Before 3.9.1 these requests escaped the rule, and got the headers of the next one that
    matched.

.. _`obsolete`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
