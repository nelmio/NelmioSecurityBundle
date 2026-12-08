Flexible HTTPS/SSL Handling
===========================

What it protects against
------------------------

On a site that also answers over plain HTTP, the session cookie of a logged-in user travels unencrypted
as soon as they reach an HTTP page. Anyone on the same network, an open Wi-Fi for instance, can copy it
and use the session as if they were that user: this is session hijacking, or sidejacking.

Flexible SSL keeps the session cookie (and the remember-me cookie) secure, so the browser only sends it
over HTTPS, and redirects logged-in users to HTTPS when they reach an HTTP page. Anonymous users can keep
browsing over HTTP. Prefer :doc:`/forced-ssl` whenever you can: pages served over HTTP remain open to
eavesdropping and tampering.

Configuration
-------------

The best way to handle SSL securely is to enable it for your entire site.

However in some cases this is not desirable, be it for caching or performance
reasons, or simply because most visitors of your site are anonymous and don't
benefit much from the added privacy and security of SSL.

If you don't want to enable SSL across the board, you need to avoid that people
on insecure networks (typically open Wi-Fi) get their session cookie stolen by
sending it non-encrypted. The way to achieve this is to set your session cookie
to be secure as such - but don't do it just yet, keep reading to the end.

.. code-block:: yaml

    # config/packages/framework.yaml
    framework:
        session:
            cookie_secure: true

If you use the remember-me functionality, you would also mark that one as secure:

.. code-block:: yaml

    # config/packages/security.yaml
    security:
        firewalls:
            somename:
                remember_me:
                    secure: true

Now if you do this, you have two problems. First, insecure pages will not be
able to use the session anymore, which can be inconvenient. Second, if a logged
in user gets to a non-HTTPS page of your site, they are seen as anonymous since
their browser will not send the session cookie. To fix this, this bundle sets a
new insecure cookie (``flexible_ssl.cookie_name``, defaults to ``auth``) once a
user logs in. That way, if any page is accessed insecurely by a logged in user,
they are redirected to the secure version of the page, and their session is then
visible to the framework. This cookie is not secure, so that it reaches the pages
served over HTTP, but it is ``HttpOnly``: scripts cannot read it. Before 3.9.1
it was not ``HttpOnly``: a script that read this cookie to know whether the user
is logged in no longer sees it, and needs another signal from your application.

Enabling the ``flexible_ssl`` option of the NelmioSecurityBundle will make sure
that logged-in users are always seeing secure pages, and it will make sure
their session cookie is secure, but anonymous users will still be able to have
an insecure session, if you need to use it to store non critical data like
language settings and whatnot. The remember-me cookie will also be made always
secure, even if you leave the setting to false.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        flexible_ssl:
            cookie_name: auth
            unsecured_logout: false

The ``auth`` cookie is cleared automatically when users log out.

On logout, if you would like users to be redirected to an unsecure page set
``unsecured_logout`` to true.

.. caution::

    ``flexible_ssl`` and ``forced_ssl`` can not be enabled together.
