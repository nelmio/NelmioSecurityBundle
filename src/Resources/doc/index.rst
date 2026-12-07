NelmioSecurityBundle
====================

The NelmioSecurityBundle provides additional security features for your Symfony application.

Installation
------------

The bundle requires PHP 7.4 or newer and Symfony 5.4, 6.3, 6.4, 7.x or 8.x.

Require the ``nelmio/security-bundle`` package in your composer.json and update
your dependencies:

.. code-block:: terminal

    $ composer require nelmio/security-bundle

The bundle should be automatically enabled by `Symfony Flex`_. If you don't use
Flex, you'll need to manually enable the bundle by adding the following line in
the ``config/bundles.php`` file of your project::

    <?php
    // config/bundles.php

    return [
        // ...
        Nelmio\SecurityBundle\NelmioSecurityBundle::class => ['all' => true],
        // ...
    ];

Features
--------

Each feature is opt-in, is configured under the ``nelmio_security`` key, and has its own page. Each page
starts with the attacks the feature protects against.

* :doc:`Content Security Policy </content-security-policy>`: tells the browser where the scripts, styles,
  frames and other resources of your pages may come from. Protects against cross-site scripting (XSS) and
  other content injections.

  * :doc:`Inline scripts and styles </csp-inline-scripts>`: hashes and nonces to allow your own inline
    scripts and styles without allowing the injected ones.
  * :doc:`Violation reports </csp-reporting>`: collects the reports browsers send when they block something.

* :doc:`Signed Cookies </signed-cookies>`: signs the cookies you choose. Protects against users changing
  the value of these cookies. They are not encrypted: their content stays visible to the user.

* :doc:`Clickjacking Protection </clickjacking>`: sends the ``X-Frame-Options`` header. Protects against
  other sites displaying your pages in a frame to trick users into clicking on them.

* :doc:`External Redirects Detection </external-redirects>`: logs, blocks or overrides the redirects to
  other hosts. Protects against open redirects, used to send users to phishing sites from links on your
  domain.

* :doc:`Forced HTTPS/SSL Handling </forced-ssl>`: redirects to HTTPS and sends the
  ``Strict-Transport-Security`` (HSTS) header. Protects against eavesdropping and tampering on the network,
  including SSL stripping.

* :doc:`Flexible HTTPS/SSL Handling </flexible-ssl>`: keeps the session cookie secure on sites that do not
  force HTTPS everywhere. Protects against session cookies being stolen on insecure networks.

* :doc:`Content Type Sniffing </content-type-sniffing>`: sends ``X-Content-Type-Options: nosniff``.
  Protects against files being run as scripts or stylesheets when their content type says otherwise.

* :doc:`XSS Protection </xss-protection>` (deprecated): sends the legacy ``X-XSS-Protection`` header, which
  current browsers ignore.

* :doc:`Referrer Policy </referrer-policy>`: sends the ``Referrer-Policy`` header. Protects against the URLs
  of your pages, and the tokens or identifiers they hold, leaking to other sites through the ``Referer``
  header.

* :doc:`Permissions Policy </permissions-policy>`: sends the ``Permissions-Policy`` header. Protects against
  injected scripts and embedded frames using browser features such as the camera, the microphone or the
  location of the user.

* :doc:`Cross-Origin Isolation </cross-origin-isolation>`: sends the ``Cross-Origin-Embedder-Policy``,
  ``Cross-Origin-Opener-Policy`` and ``Cross-Origin-Resource-Policy`` headers. Protects against other sites
  reaching your windows and reading your resources, through tabnabbing, cross-site leaks and Spectre-type
  attacks.

* :doc:`Configuration Check </security-check>`: the ``nelmio:security:check`` command reviews the
  configuration against a baseline of security headers, and can run in a CI pipeline. Protects against
  configuration mistakes that leave the attacks above open.

* :doc:`Web Profiler Panel </web-profiler>`: shows, in the Symfony profiler, the security headers of each
  response, its Content Security Policy, the signed cookies and the violation reports. Protects against
  sending a misconfigured protection to production unnoticed.

* :doc:`Testing the Security Headers </testing>`: PHPUnit assertions that check the security headers of
  your responses in your functional tests. Protects against a change that silently drops or weakens a
  header.

Upgrading
---------

* :doc:`Upgrading from 3.9 to 3.10 </upgrade-3.10>`

Maximum Security Configuration
------------------------------

This is the configuration that provides maximum security protection, but you
should read the page of each feature for detailed recommendations:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        # signs/verifies the cookies listed by name, never the session cookie
        signed_cookie:
            names: ['my_cookie']
        # prevents framing of the entire site
        clickjacking:
            paths:
                '^/.*': DENY
            hosts:
                - '^foo\.com$'
                - '\.example\.org$'

        # prevents redirections outside the website's domain
        external_redirects:
            abort: true
            log: true

        # prevents inline scripts, unsafe eval, external scripts/images/styles/frames, etc
        csp:
            hosts: []
            content_types: []
            enforce:
                level1_fallback: false
                report-uri: '%router.request_context.base_url%/my-csp-report'
                default-src:
                    - 'none'
                script-src:
                    - 'self'
                upgrade-insecure-requests: true # defaults to false, upgrades HTTP requests to HTTPS transport

        # disables content type sniffing for script resources
        content_type:
            nosniff: true

        # Send a full URL in the ``Referer`` header when performing a same-origin request,
        # only send the origin of the document to secure destination (HTTPS->HTTPS),
        # and send no header to a less secure destination (HTTPS->HTTP).
        # If ``strict-origin-when-cross-origin`` is not supported, use ``no-referrer`` policy,
        # no referrer information is sent along with requests.
        referrer_policy:
            enabled: true
            policies:
                - 'no-referrer'
                - 'strict-origin-when-cross-origin'

        # forces HTTPS handling, don't combine with flexible mode
        # and make sure you have SSL working on your site before enabling this
    #    forced_ssl:
    #        hsts_max_age: 2592000 # 30 days
    #        hsts_subdomains: true
    #        redirect_status_code: 302 # default, switch to 301 for permanent redirects

        # flexible HTTPS handling, read the detailed config info
        # and make sure you have SSL working on your site before enabling this
    #    flexible_ssl:
    #        cookie_name: auth
    #        unsecured_logout: false

        permissions_policy:
            enabled: true
            policies:
                # Media permissions
                camera: []
                microphone: []

                # Location and sensors
                geolocation: []
                accelerometer: []
                gyroscope: []
                magnetometer: []

                # Payment and authentication
                payment: ['self']
                publickey_credentials_get: ['self']

                # Display and interaction
                fullscreen: ['self']
                picture_in_picture: ['self']
                autoplay: []

        cross_origin_isolation:
            enabled: true
            paths:
                '^/.*':
                    coep: require-corp
                    coop: same-origin
                    corp: same-origin

.. _`Symfony Flex`: https://symfony.com/doc/current/setup/flex.html
