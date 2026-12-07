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

The toolbar shows the number of security headers of the response, and turns yellow when the policy is
missing or a signed cookie was rejected.

The policy is shown as the bundle sent it: the web debug toolbar then adds its own nonces to it.

.. _`Symfony profiler`: https://symfony.com/doc/current/profiler.html
