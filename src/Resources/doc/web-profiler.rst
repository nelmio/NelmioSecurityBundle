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
* the :doc:`signed cookies </signed-cookies>` the response issues, and the ones the browser sent with a
  missing or invalid signature, which the application never sees;
* on a request to the :doc:`report endpoint </csp-reporting>`, the violation reports it carried, and
  whether each one was logged or dismissed as noise;
* the findings of the :doc:`nelmio:security:check </security-check>` command, for the configuration of the
  current environment. Production often has another configuration: run the command with ``--env=prod``
  to review it.

The toolbar shows the grade, or the number of security headers on a redirect, and turns yellow when the
policy is missing or a signed cookie was rejected.
The grade alone never changes its color.

The policy is shown as the bundle sent it: the web debug toolbar then adds its own nonces to it.

The headers grade
-----------------

The grade is indicative. It helps to spot a missing header or a weak value while you work on a page; it
does not certify the security of the application, and it is not the grade an external scanner gives the
deployed site:

* it reads the response as the application sent it, in the environment of the request. The web server, a
  proxy or a CDN can add, change or remove headers, and production often has another configuration;
* its rules are close to those of `securityheaders.com`_, not the same;
* it reviews headers and cookie attributes only, not what the application does with them.

Six headers count: ``Strict-Transport-Security``, ``Content-Security-Policy``, ``X-Frame-Options``,
``X-Content-Type-Options``, ``Referrer-Policy`` and ``Permissions-Policy``. Each missing header lowers the
grade by one letter, from A to F. A response with all of them gets A+, or A when one of the weaknesses is a
warning or an error, such as ``'unsafe-inline'`` without a nonce or a short ``max-age``. Two cases count as
sent: ``Strict-Transport-Security`` over HTTP when the bundle sends it over HTTPS, since browsers ignore it
over HTTP, and ``X-Frame-Options`` when the ``frame-ancestors`` directive of the policy replaces it.
Redirects are not graded.

The ``Cross-Origin-Opener-Policy``, ``Cross-Origin-Embedder-Policy`` and ``Cross-Origin-Resource-Policy``
headers are listed apart, and do not count yet.

Check the deployed site with an external scanner, or the developer tools of the browser.

.. _`Symfony profiler`: https://symfony.com/doc/current/profiler.html
.. _`securityheaders.com`: https://securityheaders.com/
