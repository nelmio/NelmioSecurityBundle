Checking the Configuration
==========================

What it protects against
------------------------

The command protects against nothing at runtime: it catches the configuration mistakes that leave open
the attacks described on the other pages. For instance a policy that allows ``'unsafe-eval'`` leaves
cross-site scripting open, a session cookie without the ``Secure`` attribute can be stolen on the network,
and a site without HSTS remains open to SSL stripping. Run it in your CI pipeline, so that a change of the
configuration cannot weaken these protections unnoticed.

Usage
-----

.. versionadded:: 3.10

    The ``nelmio:security:check`` command was introduced in 3.10.

The ``nelmio:security:check`` command reviews the configuration of the bundle, and the one of
the session cookie, against the baseline of security headers every application should send.
It is registered when ``symfony/console`` is installed:

.. code-block:: terminal

    $ php bin/console nelmio:security:check

Each finding has an identifier, a level and a recommendation:

=============================== ======= ==============================================================
Check                           Level   Reported when
=============================== ======= ==============================================================
``hsts.missing``                warning ``forced_ssl`` is disabled, or sends no ``Strict-Transport-Security`` header
``hsts.max_age``                warning ``hsts_max_age`` is shorter than one year (31536000 seconds)
``hsts.subdomains``             info    ``hsts_subdomains`` is not set
``hsts.preload``                warning ``hsts_preload`` is set without the subdomains or a one-year ``max-age``
``nosniff.missing``             warning ``content_type.nosniff`` is not set
``framing.missing``             warning nothing restricts framing: no ``clickjacking`` rule but ``ALLOW`` ones, and no enforced ``frame-ancestors``, or one that allows ``*``, ``http:`` or ``https:``
``framing.allow_from``          warning a ``clickjacking`` path sends ``ALLOW-FROM``, which browsers ignore
``framing.unreachable_rule``    warning a ``clickjacking`` rule matching every path comes before other rules
``framing.routes``              info    a route sends ``X-Frame-Options: SAMEORIGIN``, or no such header, with ``#[FrameOptions]``
``referrer_policy.missing``     warning ``referrer_policy`` is disabled
``referrer_policy.weak``        warning the last policy of the list is ``unsafe-url`` or ``no-referrer-when-downgrade``
``referrer_policy.routes``      info    a route sends more to other origins with ``#[ReferrerPolicy]`` than the configured policy
``permissions_policy.missing``  warning ``permissions_policy`` is disabled
``permissions_policy.empty``    warning ``permissions_policy`` is enabled without any feature
``permissions_policy.routes``   info    a route allows a feature to more origins with ``#[PermissionsPolicy]``
``csp.missing``                 warning ``csp`` is disabled, or sets no directive
``csp.report_only``             info    the policy is only reported, nothing is blocked
``csp.script_src``              warning the policy sets neither ``script-src`` nor ``default-src``
``csp.unsafe_eval``             error   the policy allows ``'unsafe-eval'`` for scripts
``csp.unsafe_inline``           warning the policy allows ``'unsafe-inline'`` scripts without a nonce, a hash or ``'strict-dynamic'``
``csp.script_wildcard``         error   the policy allows scripts from ``*``, ``http:``, ``https:`` or ``data:``
``csp.object_src``              info    the policy sets neither ``object-src`` nor ``default-src``
``csp.base_uri``                info    the policy does not set ``base-uri``
``csp.default_src``             info    the policy does not set ``default-src``
``csp.routes``                  info    a route allows more sources with ``#[ContentSecurityPolicy]``
``corp.missing``                warning no path of ``cross_origin_isolation`` sets ``corp``
``isolation.incomplete``        info    a path sets COEP without ``coop: same-origin``, so it is not isolated
``isolation.report_to``         warning a path uses ``report_only`` without ``report_to``
``isolation.unreachable_rule``  warning a ``cross_origin_isolation`` rule matching every path comes before other rules
``session_cookie.secure``       warning the session cookie is not ``Secure``
``session_cookie.httponly``     warning the session cookie is not ``HttpOnly``
``session_cookie.samesite``     warning the session cookie is not ``SameSite=Lax`` or ``Strict``
``session_cookie.prefix``       info    the name of the session cookie has no ``__Host-`` (or ``__Secure-``) prefix
``session_cookie.signed``       error   ``signed_cookie`` signs the session cookie
``external_redirects.missing``  info    ``external_redirects`` is not configured
``external_redirects.log_only`` info    ``external_redirects`` neither aborts nor overrides the redirects
``xss_protection.enabled``      warning ``xss_protection`` sends ``X-XSS-Protection: 1``
=============================== ======= ==============================================================

The ``*.routes`` checks are described under `Reviewing the routes`_. The other CSP checks read
``csp.enforce``, or ``csp.report`` when nothing is enforced. The session
cookie checks run when sessions are enabled, and read the ``framework.session`` options, or
the PHP settings for the options left out.

The command reads the configuration only: it does not see a header set by the web server, a
proxy or a CDN. Skip those checks with ``--ignore``, by identifier or by group:

.. code-block:: terminal

    $ php bin/console nelmio:security:check --ignore=hsts --ignore=corp.missing

.. caution::

    Ignoring ``xss_protection.enabled``, the ``xss_protection`` group or ``framing.allow_from`` is
    deprecated since 3.10. These checks look at the ``xss_protection`` option and the ``ALLOW-FROM``
    value of ``clickjacking``, both deprecated: 4.0 removes them, and refuses to ignore a check it does
    not know. Fix what they report, then remove these ``--ignore`` options.

The command fails when a finding reaches the level of ``--fail-on``: ``error``, ``warning``
(the default), ``info``, or ``none`` to never fail. Its exit code is ``0`` when it passes, ``1``
when it fails, and ``2`` when an option is invalid: an unknown ``--format`` or ``--fail-on``
value, or an ``--ignore`` that matches no check.

Reviewing the routes
--------------------

A controller can relax the policies of its page with the ``#[ContentSecurityPolicy]``,
``#[FrameOptions]``, ``#[ReferrerPolicy]`` and ``#[PermissionsPolicy]`` attributes. The command lists
these routes, with one finding for each policy a route relaxes, so that the relaxations of the
application can be reviewed in one place:

.. code-block:: text

     INFO  csp.routes
       The route "video_show" (App\Controller\VideoController::show()) relaxes the Content Security Policy: frame-src now allows https://player.vimeo.com.
       → Make sure the page needs these sources, and allow them as precisely as it can.

A route is listed when its attributes allow more than the configuration:

* ``csp.routes``: a directive allows sources it did not, once the changes are applied to the configured
  policies as they are when the page is served. The message points out the values that open the policy
  to injected code, such as ``'unsafe-eval'`` in ``script-src`` or ``*`` in ``frame-ancestors``;
* ``framing.routes``: the route sends ``X-Frame-Options: SAMEORIGIN``, or no such header (``ALLOW``). The
  message tells whether an enforced ``frame-ancestors`` directive still restricts the sites that can
  frame the page;
* ``referrer_policy.routes``: the referrer policy of the route sends more to other origins, the origin
  or the full URL, than the configured one;
* ``permissions_policy.routes``: a feature is allowed to origins that the configured allowlist, or the
  one browsers give it, does not hold.

These findings are of the ``info`` level, so they do not fail the command by default. An attribute that
the bundle refuses is reported at the ``error`` level: the page throws an exception instead of being
served. A header the bundle does not send, such as ``Referrer-Policy`` when ``referrer_policy`` is
disabled, is not reviewed: the attribute changes nothing there.

The attributes are read from the code, without running a request:

* a change made by the ``SecurityHeaders`` service or the ``csp_add_source()`` Twig function is not
  listed;
* a route is listed even when the bundle leaves its responses out, for instance through ``csp.hosts`` or
  ``clickjacking.content_types``;
* a controller given by a service id rather than by its class, such as
  ``app.controller.video::show``, is not read: run the command with ``-v`` to list these routes.

Symfony applies the attributes of controllers from 6.2 on, and PHP 7.4 reads attributes as comments:
on an older version, the command says that it does not review the routes.

The :doc:`profiler </web-profiler>` shows these findings for the route of each request, in its
"Configuration review" tab.

Output formats
--------------

The findings are printed as text by default (``--format=txt``). With ``--format=json``, they are
printed as JSON, for a CI pipeline or another tool:

.. code-block:: json

    {
        "findings": [
            {
                "id": "hsts.missing",
                "level": "warning",
                "message": "...",
                "recommendation": "..."
            }
        ]
    }
