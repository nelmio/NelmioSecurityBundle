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
``referrer_policy.missing``     warning ``referrer_policy`` is disabled
``referrer_policy.weak``        warning the last policy of the list is ``unsafe-url`` or ``no-referrer-when-downgrade``
``permissions_policy.missing``  warning ``permissions_policy`` is disabled
``permissions_policy.empty``    warning ``permissions_policy`` is enabled without any feature
``csp.missing``                 warning ``csp`` is disabled, or sets no directive
``csp.report_only``             info    the policy is only reported, nothing is blocked
``csp.script_src``              warning the policy sets neither ``script-src`` nor ``default-src``
``csp.unsafe_eval``             error   the policy allows ``'unsafe-eval'`` for scripts
``csp.unsafe_inline``           warning the policy allows ``'unsafe-inline'`` scripts without a nonce, a hash or ``'strict-dynamic'``
``csp.script_wildcard``         error   the policy allows scripts from ``*``, ``http:``, ``https:`` or ``data:``
``csp.object_src``              info    the policy sets neither ``object-src`` nor ``default-src``
``csp.base_uri``                info    the policy does not set ``base-uri``
``csp.default_src``             info    the policy does not set ``default-src``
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

The CSP checks read ``csp.enforce``, or ``csp.report`` when nothing is enforced. The session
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
