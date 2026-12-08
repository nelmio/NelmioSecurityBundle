Upgrading from 3.10 to 4.0
==========================

4.0 is 3.10 without its deprecations: it adds no feature. Upgrade to 3.10 first and fix the deprecations
it reports, as described in :doc:`/upgrade-3.10`. Once your application triggers none, upgrade to 4.0:

.. code-block:: terminal

    $ composer require nelmio/security-bundle:^4.0

Requirements
------------

* PHP 8.4 or newer is required.
* Symfony 7.4 or 8.x is required: support for Symfony 5.4 and 6.4 has been dropped.
* The Twig integration (the ``cspscript`` and ``cspstyle`` tags and the ``csp_nonce()`` function) requires
  Twig 3.21 or newer, the version Symfony 7.4 requires.
* The bundle no longer requires ``ua-parser/uap-php``. If your application uses it, require it in its
  ``composer.json``.
* The bundle no longer requires ``symfony/yaml`` and ``symfony/security-csrf``, which it does not use. If your
  application uses them, for instance for its YAML configuration files, require them in its ``composer.json``.
  ``symfony/security-core`` is no longer required directly either, but still comes with
  ``symfony/security-http``. Neither is ``symfony/deprecation-contracts``, since 4.0 triggers no
  deprecation: it still comes with the Symfony components.
* The constructor of ``Nelmio\SecurityBundle\Twig\Node\CSPNode`` no longer takes the tag as third argument:
  Twig sets the tag of the node itself since version 3.12. This only matters if you build this node yourself.

Content Security Policy
-----------------------

* The ``browser_adaptive`` option of ``csp.enforce`` and ``csp.report`` has been removed. Remove it from
  your configuration, whatever its value: every browser now gets the whole policy, and ignores the
  directives it does not support.
* The ``Nelmio\SecurityBundle\UserAgent`` namespace has been removed: ``UserAgentParser``,
  ``UserAgentParserInterface``, ``UAFamilyParser``, ``UAFamilyParserInterface`` and
  ``PsrCacheUAFamilyParser``. A parser declared for ``browser_adaptive.parser`` can be removed as well.
* The ``nelmio_security.ua_parser`` and ``nelmio_security.ua_parser.ua_php`` services have been removed.
* The ``PolicyManager`` class and the ``nelmio_security.policy_manager`` service, deprecated since 3.10, have
  been removed. ``DirectiveSet`` and ``ConfigurationDirectiveSetBuilder`` no longer take a policy manager:
  ``new DirectiveSet()``, ``DirectiveSet::fromConfig($config, $kind)``,
  ``new ConfigurationDirectiveSetBuilder($config, $kind)`` and
  ``ConfigurationDirectiveSetBuilder::create($config, $kind)``.
* The ``nelmio_security.ua_parser.ua_php.provider`` service has been removed, and the constructor of
  ``BrowserBugsNoiseDetector`` has no argument any more: passing a user agent parser, deprecated since
  3.10, is no longer possible. The ``browser_bugs`` filter no longer recognizes the false positives of
  Firefox 48 and older, as in 3.10 without a parser.
* The ``plugin-types``, ``prefetch-src`` and ``block-all-mixed-content`` directives have been removed:
  they are not part of the Content Security Policy specification any more, or are obsolete. Remove them
  from ``csp.enforce`` and ``csp.report``, whatever their value: the configuration now rejects them, and
  ``DirectiveSet::setDirective()``, ``setDirectives()`` and ``getDirective()`` throw an
  ``InvalidArgumentException`` for these names, whatever the value, including an empty one. Use
  ``object-src`` to restrict plugins and ``upgrade-insecure-requests`` to deal with mixed content.
* The ``unsafe-allow-redirects`` keyword is not quoted automatically any more: it belonged to the
  ``navigate-to`` directive, which was removed from the specification. Remove it from your source lists.
* Setting a directive that takes a value to ``true``, deprecated since 3.10, is no longer possible:
  ``DirectiveSet::setDirective()`` and ``setDirectives()`` throw an ``InvalidArgumentException`` instead of
  sending the directive without a value. Set a source list to ``'none'`` to allow nothing. The
  configuration rejects ``report-to: true``: set ``report-to`` to the name of a reporting endpoint.
  ``sandbox: true`` and the directives that take no value, such as ``upgrade-insecure-requests``, still
  accept ``true``.
* A ``;``, a ``,`` or a line break in the value of a directive, deprecated since 3.10, is no longer
  accepted: the configuration rejects it, and ``DirectiveSet::setDirective()`` and ``setDirectives()``
  throw an ``InvalidArgumentException``. A ``;`` starts another directive and a ``,`` another policy: set
  each directive on its own, and percent-encode these characters in a URL (``%3B`` and ``%2C``).
* ``ConfigurationDirectiveSetBuilder::buildDirectiveSet()``, the ``nelmio_security.directive_set_builder.*``
  services, returns a copy of the configured policy at each call instead of one shared object. A decorator
  that changes what it gets no longer changes the policy of the following requests of a long-running
  process; one that already clones it works as before. A change made once to the returned object, to
  alter the policy of every request, is lost: make it in a decorator, at each call.
* ``ContentSecurityPolicyListener::addSha()`` throws an ``InvalidArgumentException`` when the signature
  holds anything but letters, digits, ``+``, ``/``, ``=``, ``-`` and ``_``, deprecated since 3.10: a
  signature is sent between quotes, and what follows a quote is read as another source or directive.
* The report endpoint, ``Report::allFromRequest()`` and ``Report::fromRequest()`` refuse a request of more
  than 1 MiB (``Report::MAX_BODY_LENGTH``), deprecated since 3.10: the endpoint answers with a ``413``
  status code, the two methods throw an ``InvalidPayloadException`` with that code. A request that declares
  such a ``Content-Length`` is not read. Keep a limit on your web server: it comes first.
* A report sent to ``report-uri`` only keeps the fields the specification defines, when they have the
  expected type, and its values are cut at 8192 bytes: keeping it as the client sent it, deprecated since
  3.10, is no longer possible. The second argument of ``Report::allFromRequest()`` and
  ``Report::fromRequest()``, and the fourth one of the ``ContentSecurityPolicyController`` constructor,
  have been removed: remove them, the reports are always reduced this way. The
  ``csp.report_endpoint.known_fields_only`` option is still accepted when set to ``true``, as 3.10 asked,
  and changes nothing; ``false`` is refused. A later 4.x version deprecates the option.
* The constructor of ``ContentSecurityPolicyListener`` only accepts ``DirectiveSetBuilderInterface``
  instances for its first two arguments: passing a ``DirectiveSet``, deprecated since 3.5, is no longer
  possible. The internal ``LegacyDirectiveSetBuilder`` class has been removed.
* The ``getReport()`` and ``getEnforcement()`` methods of ``ContentSecurityPolicyListener``, deprecated
  since 3.5, have been removed. Decorate the ``nelmio_security.directive_set_builder.report`` or
  ``nelmio_security.directive_set_builder.enforce`` service to change the policy, see
  :doc:`/content-security-policy`.
* The ``compat_headers`` option, deprecated since 3.10, has been removed, and the policy is no longer sent
  in the ``X-Content-Security-Policy`` and ``X-Content-Security-Policy-Report-Only`` headers, which only
  Internet Explorer 10 and 11, and Firefox before version 23, read. Remove the option from your
  configuration, whatever its value.
* Sharing the CSP nonce, deprecated since 3.10, is no longer possible: scripts and styles always get
  distinct nonces. ``csp_nonce('script')`` is only accepted on scripts, and ``csp_nonce('style')`` only on
  styles. If you did not set ``csp.nonce.shared`` to ``false`` in 3.10, give each element, and each
  library you give a nonce, the nonce of its kind (see :doc:`/csp-inline-scripts`). The option is still
  accepted when set to ``false``, as 3.10 asked, and changes nothing; ``true`` is refused. A later 4.x
  version deprecates the option.
* The constructor of ``ContentSecurityPolicyListener`` no longer takes the ``$compatHeaders`` argument,
  its fifth one, nor the ``$sharedNonce`` argument, its last one: the arguments that followed
  ``$compatHeaders`` move up by one. This only matters if you build the listener yourself.

Clickjacking
------------

* The ``ALLOW-FROM`` value of the ``clickjacking.paths`` options, deprecated since 3.10, is no longer
  accepted: the configuration rejects it. Browsers ignore an ``X-Frame-Options`` header holding it, so
  any site could display these pages in a frame. Set these paths to ``ALLOW``, and list the sites allowed
  to frame them in the ``frame-ancestors`` directive of the Content Security Policy.
* The ``nelmio:security:check`` command no longer has the ``framing.allow_from`` check, and refuses to
  ignore it, as any check it does not know: ignoring it is deprecated since 3.10. Remove
  ``--ignore=framing.allow_from`` from the scripts that run the command.

Permissions Policy
------------------

* The ``interest_cohort`` directive, deprecated since 3.10, has been removed: it controlled FLoC, an
  experiment Chrome ended in 2021. Remove it from ``permissions_policy.policies``, whatever its value: the
  configuration now rejects it.
* The ``browsing_topics`` and ``attribution_reporting`` directives, deprecated since 3.10, have been
  removed: they controlled the Topics and Attribution Reporting APIs, which Google retired with the other
  Privacy Sandbox APIs. Remove them from ``permissions_policy.policies``, whatever their value: the
  configuration now rejects them, and the ``Permissions-Policy`` header no longer holds them.
* An allowlist holding a value that is neither ``*``, ``self``, ``src`` nor an origin starting with
  ``http://`` or ``https://``, without space, quote or backslash, deprecated since 3.10, is no longer
  accepted: the configuration rejects it, even when the other values of the list are valid.

Cross-Origin Isolation
----------------------

* A ``report_to`` name holding a space, a quote, a backslash or a character that is not printable ASCII,
  or an empty one, deprecated since 3.10, is no longer accepted: the configuration rejects it.

XSS Protection
--------------

* The ``xss_protection`` option, deprecated since 3.4, has been removed, and the ``X-XSS-Protection``
  header is no longer sent. Remove the option from your configuration: current browsers ignore this
  header, and a :doc:`Content Security Policy </content-security-policy>` that does not allow
  ``'unsafe-inline'`` scripts replaces it.
* The ``Nelmio\SecurityBundle\EventListener\XssProtectionListener`` class and the
  ``nelmio_security.xss_protection_listener`` service have been removed.
* The ``nelmio:security:check`` command no longer has the ``xss_protection.enabled`` check, and refuses to
  ignore it, as any check it does not know: ignoring it is deprecated since 3.10. Remove
  ``--ignore=xss_protection`` or ``--ignore=xss_protection.enabled`` from the scripts that run the command.
