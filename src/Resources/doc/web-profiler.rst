Web Profiler Panel
==================

What it protects against
------------------------

The panel protects against nothing at runtime: it shows, in the Symfony profiler of your development
environment, what the bundle did for each request. A header that is not sent, a policy that blocks one of
your scripts or a cookie whose signature is rejected shows up while you work on the page, instead of in
production.

Usage
-----

.. versionadded:: 3.10

    The web profiler panel was introduced in 3.10.

The panel is registered when the `Symfony profiler`_ is enabled, usually by installing
``symfony/web-profiler-bundle`` in the development environment. Nothing is registered when the profiler is
disabled. For each request, the "Nelmio Security" panel shows:

* an indicative grade of the security headers of the response, from A+ to F, with their weaknesses (see
  `The headers grade`_);
* the security headers of the response, and for each header that is not sent, why: the option that sends
  it is not set, the request came over HTTP (``Strict-Transport-Security``), no path rule matched, or the
  response is a redirect;
* the Content Security Policy, directive by directive, with the nonces and hashes of the response in green
  and the keywords that weaken it, such as ``'unsafe-inline'`` or ``'unsafe-eval'``, in red. When no policy
  is sent, the panel says why: a redirect, the ``hosts``, ``content_types`` or ``request_matcher`` options,
  or the output of ``dump()`` (see :doc:`/csp-inline-scripts`);
* the changes the page made to its policy, with the ``#[ContentSecurityPolicy]`` attribute, the
  ``SecurityHeaders`` service or the ``csp_add_source()`` Twig function: what made each change, and why a
  change was not applied (see :doc:`/content-security-policy`). The changes made to ``Permissions-Policy``,
  ``X-Frame-Options`` and ``Referrer-Policy`` are listed with the security headers;
* the :doc:`signed cookies </signed-cookies>` the response issues, and the ones the browser sent with a
  missing or invalid signature, which the application never sees;
* on a request to the :doc:`report endpoint </csp-reporting>`, the violation reports it carried, and
  whether each one was logged or dismissed as noise;
* the findings of the :doc:`nelmio:security:check </security-check>` command, for the configuration of the
  current environment, and for the route of the request: whether the attributes of its controller relax a
  policy. Production often has another configuration: run the command with ``--env=prod`` to review it.

The toolbar shows the grade, or the number of security headers on a redirect, and turns yellow when the
policy is missing or a signed cookie was rejected.
The grade only colors its own badge, green for A, yellow for B and C, red below: it never changes the
color of the toolbar item or of the profiler menu.

The policy is shown as the bundle sent it: the web debug toolbar then adds its own nonces to it.

The headers grade
-----------------

The grade is indicative: it only sees the headers the application sends. The web server or a CDN
(Caddy, FrankenPHP, nginx, Cloudflare...) may add others, and production often has another configuration:
check the deployed site on services like `securityheaders.com`_.

Six headers count: ``Strict-Transport-Security``, ``Content-Security-Policy``, ``X-Frame-Options``,
``X-Content-Type-Options``, ``Referrer-Policy`` and ``Permissions-Policy``. Each one not sent costs a
letter, from A to F. With all of them, the grade is A+, or A when a warning remains. Over HTTP,
``Strict-Transport-Security`` counts when the bundle sends it over HTTPS; ``X-Frame-Options`` counts when
the policy has ``frame-ancestors``. Redirects are not graded, and the ``Cross-Origin-*`` headers are listed
without counting.

.. _`Symfony profiler`: https://symfony.com/doc/current/profiler.html
.. _`securityheaders.com`: https://securityheaders.com/
