Forced HTTPS/SSL Handling
=========================

What it protects against
------------------------

Over plain HTTP, anyone on the network path between the user and your server (an open Wi-Fi, a
compromised router, a proxy) can read and change the traffic: steal the session cookie, read what the
user types in a form, inject scripts or ads into the pages.

Redirecting to HTTPS protects the requests that follow the redirect. The first request still goes out
over HTTP, and an attacker on the network can answer it instead of your server and keep the user on an
HTTP copy of your site: this is called SSL stripping. HTTP Strict Transport Security (HSTS) closes that
gap. Once the browser has received the ``Strict-Transport-Security`` header, it switches to HTTPS on its
own, before sending anything, and does not let the user click through a certificate error.

===============================  =============================================================================================
Option                           Protects against
===============================  =============================================================================================
``forced_ssl`` (the redirect)    Eavesdropping and tampering on the requests that follow the redirect
``hsts_max_age``                 SSL stripping on the later visits, for as long as the browser remembers the header
``hsts_subdomains``              The same attacks on the subdomains, including an HTTP subdomain used to set cookies for your domain
``hsts_preload``                 SSL stripping on the very first visit, once your site is in the preload list of the browsers
===============================  =============================================================================================

Configuration
-------------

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

.. caution::

    A host pattern matches anywhere in the host name unless you anchor it: ``example\.org`` also matches
    ``example.org.attacker.test``. Start it with ``^`` or ``\.`` and end it with ``$``, and escape the dots.

To change the way the redirect is done to a permanent redirect for example, you can set:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        forced_ssl:
            enabled: true
            redirect_status_code: 301

HTTP Strict Transport Security
------------------------------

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

.. _`HTTP Strict Transport Security (HSTS)`: https://datatracker.ietf.org/doc/html/rfc6797
.. _`HSTS Preload List`: https://hstspreload.org/
.. _`Can I use HSTS?`: https://caniuse.com/stricttransportsecurity
