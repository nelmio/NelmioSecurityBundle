External Redirects Detection
============================

What it protects against
------------------------

An open redirect is a URL of your site that redirects to a target taken from the request, such as a
``?redirect=`` or ``?next=`` parameter, without checking it. An attacker sends a link pointing to your
domain, which the victim and their spam filter trust, and the victim lands on the attacker's site: a
phishing page that looks like yours, or a download. Open redirects also defeat the allow lists of other
services that trust your domain, for instance the redirect URIs registered with an OAuth provider, and
can then leak the tokens sent to these URIs.

The bundle compares the host of each redirect response with the host of the request and with the hosts
you allow. Depending on the configuration, a redirect to another host is:

==============  ===================================================================================
Option          Effect
==============  ===================================================================================
``log``         Logged at the warning level; the redirect still happens, so this only detects
``abort``       Replaced by a 403 response
``override``    Replaced by a redirect to a route or a URL of your own
``allow_list``  Allowed when its host is listed, or one of its parent domains unless that domain
                sets ``subdomains: false``
==============  ===================================================================================

Configuration
-------------

This feature helps you detect and prevent redirects to external sites. This can
easily happen by accident if you carelessly take query parameters as redirection target.

You can log those (it's logged at warning level) by turning on logging:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            log: true

You can abort the redirects (they are replaced by a 403 response):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true

Or you can override them, replacing the redirect's ``Location`` header by a
route name or another URL (``abort`` and ``override`` cannot be combined):

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            # redirect to the 'home' route
            override: home
            # use this to redirect to another URL
            # override: /foo

If you want to display the URL that was blocked on the overriding page you can
specify the ``forward_as`` parameter, which defines which query parameter will
receive the URL. For example using the config below, doing a redirect to
``http://example.org/`` will be overridden to ``/external-redirect?redirUrl=http://example.org/``.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            # redirect and forward the overridden URL
            override: /external-redirect
            forward_as: redirUrl

Since it's quite common to have to redirect outside the website for legit
reasons, typically OAuth logins and such, you can allow a few domain names. All
their subdomains will be allowed as well, so you can allow your own website's
subdomains if needed.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true
            allow_list:
                - twitter.com
                - facebook.com

Allowing a domain allows all its subdomains, including those you do not control: the pages a hosting
platform gives its users, or a forgotten subdomain that still points to a service you no longer use, and
that anyone can take over. To allow a host without its subdomains, set its ``subdomains`` option to
``false``:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true
            allow_list:
                - twitter.com                                 # twitter.com and its subdomains
                - accounts.example.com: {subdomains: false}   # accounts.example.com only

The same entry can be written ``{host: accounts.example.com, subdomains: false}``.

.. versionadded:: 3.10

    The ``subdomains`` option was introduced in 3.10.

If you have a controller that can redirect to another host, you can also use ``ExternalRedirectResponse`` to allow the
redirect without having to configure the hosts globally. Any hosts passed to ``ExternalRedirectResponse`` are in
addition to those already configured globally. Their subdomains are allowed as well, unless their ``subdomains``
option is ``false`` (see below).

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        external_redirects:
            abort: true
            allow_list:
                - bar.com

.. code-block:: php

    use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;

    // Will be allowed even though "foo.com" is not allowed globally through the config.
    return new ExternalRedirectResponse('https://foo.com', ['foo.com', 'auth-provider.test']);

    // Will not be allowed.
    return new ExternalRedirectResponse('https://not-allowed.com', ['foo.com', 'auth-provider.test']);

    // Will be allowed because "bar.com" is allowed globally through the config.
    return new ExternalRedirectResponse('https://bar.com', ['foo.com', 'auth-provider.test']);

The hosts of an ``ExternalRedirectResponse`` take the ``subdomains`` option too, written as in ``allow_list``:

.. code-block:: php

    use Nelmio\SecurityBundle\ExternalRedirect\ExternalRedirectResponse;

    // Allows accounts.example.com, but not its subdomains, and foo.com with its subdomains.
    return new ExternalRedirectResponse('https://accounts.example.com/login', [
        'foo.com',
        ['host' => 'accounts.example.com', 'subdomains' => false],
    ]);

.. versionadded:: 3.10

    The ``subdomains`` option of the hosts of ``ExternalRedirectResponse`` was introduced in 3.10.

Deciding Which Targets Are Allowed
----------------------------------

The ``allow_list`` option only looks at the host of the target. To decide otherwise, for instance to also
require HTTPS or to read the allowed hosts from a database, implement
``Nelmio\SecurityBundle\ExternalRedirect\TargetValidator``. Its ``isTargetAllowed()`` method receives the
``Location`` of each redirect to another host than the one of the request, and returns whether it is
allowed:

.. code-block:: php

    namespace App\Security;

    use Nelmio\SecurityBundle\ExternalRedirect\TargetValidator;

    final class PartnerRedirectValidator implements TargetValidator
    {
        private const HOSTS = ['partner.example.com', 'auth.example.org'];

        public function isTargetAllowed(string $targetUrl): bool
        {
            return 'https' === parse_url($targetUrl, \PHP_URL_SCHEME)
                && \in_array(parse_url($targetUrl, \PHP_URL_HOST), self::HOSTS, true);
        }
    }

Then point the ``nelmio_security.external_redirect.target_validator`` alias to your service:

.. code-block:: yaml

    # config/services.yaml
    services:
        nelmio_security.external_redirect.target_validator: '@App\Security\PartnerRedirectValidator'

Your validator replaces the one built from ``allow_list``, which is then ignored. The hosts given to an
``ExternalRedirectResponse`` are still allowed, and a target your validator refuses is logged, aborted or
overridden as configured.
