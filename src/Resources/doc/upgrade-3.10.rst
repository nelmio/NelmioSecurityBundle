Upgrading from 3.9 to 3.10
==========================

3.10 is the last minor version of 3.x. It keeps the requirements of 3.9, and code written for 3.9 keeps
working, apart from the cases listed below: update the package, check the changes in behavior below, then
fix the deprecations it reports: 4.0 removes what they announce.

.. code-block:: terminal

    $ composer require nelmio/security-bundle:^3.10

Changes in behavior
-------------------

* When the DebugBundle is installed, a response carrying the output of ``dump()`` is sent without a
  Content Security Policy, so that the dump can be displayed. This only happens in your development
  environment.
* As in 3.9.1, the ``paths`` patterns of ``clickjacking`` and ``cross_origin_isolation`` are matched
  against the path of the request, without its query string: a link could select a rule with its query
  string. A pattern that relies on the query string no longer matches.
* As in 3.9.1, these patterns are also matched against the decoded path, as the router reads it:
  ``/%61dmin`` now gets the headers of the ``^/admin`` rule. A pattern written with percent-encoded
  characters still matches. They are matched against the path that follows the front controller as well:
  ``/index.php/admin`` gets the headers of the ``^/admin`` rule, and so does ``/shop/admin`` when the
  application is installed in ``/shop``. A pattern written with the directory (``^/shop/admin``) still
  matches.
* With the ``browser_bugs`` filter, on by default, the report endpoint drops the violations triggered by
  Chrome extensions: they no longer show up in your logs.
* The ``browser_bugs`` filter of the report endpoint no longer parses the user agent, so it no longer
  drops the false positives of Firefox 48 and older, released in 2016. The other browser bugs it knows
  are still dropped.
* The ``domains`` filter of the report endpoint, on by default, no longer drops the violations naming
  a host on which anyone can publish a script, or that redirects to one: ``s3.amazonaws.com``,
  ``s3-us-west-1.amazonaws.com``, ``s3.eu-central-1.amazonaws.com``, ``commondatastorage.googleapis.com``,
  ``googledrive.com``, ``github.com``, ``rawgit.com``, ``www.googletagmanager.com``, ``*.blogspot.com`` and
  ``bit.ly``. Such a report may be the trace of an injection, and now shows up in your logs. To keep
  dropping the reports of one of these hosts, list it under ``csp.report_endpoint.dismiss``, see
  :doc:`/csp-reporting`.
* Leaving ``signed_cookie.hash_algo`` out no longer triggers a deprecation, as in 3.9.1. The deprecation,
  added in 3.4, announced a new default value for 4.0, and this change does not happen: ``sha256`` stays
  the default, and the cookies signed so far stay valid.
* ``frame-src`` is left out of the header when it equals ``child-src``, and ``worker-src`` when it equals
  ``child-src``, or ``script-src`` when ``child-src`` is not set. A hash or a nonce added twice to a
  directive is sent once. Browsers fall back to these directives and ignore a repeated source, so the
  policy they apply does not change, but a test comparing the header with a string sees it change.
* The ``'inline-speculation-rules'``, ``'allow-duplicates'`` and ``'trusted-types-eval'`` keywords are
  quoted automatically, like the other keywords. Written without quotes, they used to be sent as host
  names, which matched nothing.
* The report endpoint accepts the batches of reports of the Reporting API (``application/reports+json``),
  which it used to refuse with a 400 response. If a ``report-to`` directive of yours already named it,
  these violations now go through the filters, are dispatched and logged, up to the first 100 of a
  batch. See :doc:`/csp-reporting`.
* The assertions of ``SecurityHeadersAssertionsTrait`` compare whole names and values instead of
  substrings, so a test that passed with 3.9 can fail. ``assertCspHeader()`` requires a directive by its
  name (``script-src`` is no longer satisfied by ``script-src-elem``) and looks for each value of
  ``$contains`` as one whole value of a directive: ``https://cdn.example.com`` is no longer satisfied by
  ``https://cdn.example.com.evil.test``, and a value holding a directive name, such as
  ``"default-src 'self'"``, is never found: require the directive and its value separately.
  ``assertStrictTransportSecurity()`` requires ``max-age`` to be exactly ``$maxAge``. See
  :doc:`/testing`.
* The parameters of ``ConfigurationDirectiveSetBuilder::__construct()``,
  ``ConfigurationDirectiveSetBuilder::create()`` and ``DirectiveSet::fromConfig()`` are now named
  ``$config``, ``$kind`` and ``$legacyKind``, since their first argument, the policy manager, is
  deprecated (see below). Calls with positional arguments work as before. A call with named arguments
  must use the new names, and a class extending ``ConfigurationDirectiveSetBuilder`` that overrides
  ``create()`` must declare it as ``create($config, $kind, ?string $legacyKind = null): self``.
* A ``Referrer-Policy``, ``Permissions-Policy``, ``Cross-Origin-Embedder-Policy``,
  ``Cross-Origin-Opener-Policy`` (or their ``-Report-Only`` variants), ``Cross-Origin-Resource-Policy`` or
  ``X-Content-Type-Options`` header that the response already carries is no longer replaced by the
  configured one, as was already the case for ``Content-Security-Policy``, ``X-Frame-Options``,
  ``Strict-Transport-Security`` and ``Reporting-Endpoints``. A header set by your controller, or by a
  listener of your application that runs before the bundle's, is now sent instead of the configured one:
  remove it where the configured value should apply.

New features
------------

* The Content Security Policy Level 3 directives: ``script-src-elem``, ``script-src-attr``,
  ``style-src-elem``, ``style-src-attr``, ``sandbox``, ``require-trusted-types-for``, ``trusted-types``,
  ``fenced-frame-src`` and ``webrtc``. The nonces and hashes are added to ``script-src-elem`` and
  ``style-src-elem`` as well, and the ``'trusted-types-eval'`` keyword is quoted automatically. See
  :doc:`/content-security-policy`.
* The ``reporting_endpoints`` option sends the ``Reporting-Endpoints`` header, whose endpoints the
  ``report-to`` directive and the ``report_to`` option of ``cross_origin_isolation`` name. The report
  endpoint accepts the batches of reports of the Reporting API. See :doc:`/csp-reporting`.
* The ``nelmio:security:check`` command reviews the configuration against a baseline of security headers,
  and lists the routes whose controller relaxes a policy with one of the attributes below. See
  :doc:`/security-check`.
* The ``csp.nonce.shared`` option, set to ``false``, gives scripts and styles distinct nonces. See
  :doc:`/csp-inline-scripts`.
* The ``csp.report_endpoint.known_fields_only`` option reduces the reports sent to ``report-uri`` to the
  fields the specification defines. See :doc:`/csp-reporting`.
* The ``csp.nonce.request_headers`` option lets a response reuse the nonces the page sends back, so that
  the pages Turbo inserts into the current document match its policy. It needs distinct nonces
  (``csp.nonce.shared: false``). See :doc:`/csp-inline-scripts`.
* ``ContentSecurityPolicyListener``, ``NonceGeneratorInterface`` and ``ShaComputerInterface`` can be
  autowired: the service definition that passed ``@nelmio_security.csp_listener`` to your services is no
  longer needed.
* A panel of the Symfony profiler shows the security headers, with an indicative grade, the Content
  Security Policy, the signed cookies and the violation reports of each request. See :doc:`/web-profiler`.
* A page can add sources to its Content Security Policy, or set a directive, with the
  ``#[ContentSecurityPolicy]`` attribute on its controller (Symfony 6.2 or later), the
  ``Nelmio\SecurityBundle\SecurityHeaders`` service, or the ``csp_add_source()`` Twig function. See
  :doc:`/content-security-policy`.
* A page can change its ``Permissions-Policy``, ``X-Frame-Options`` and ``Referrer-Policy`` headers with
  the ``#[PermissionsPolicy]``, ``#[FrameOptions]`` and ``#[ReferrerPolicy]`` attributes on its controller
  (Symfony 6.2 or later), or the ``setPermission()``, ``setFrameOptions()`` and ``setReferrerPolicy()``
  methods of the ``SecurityHeaders`` service. See :doc:`/permissions-policy`, :doc:`/clickjacking` and
  :doc:`/referrer-policy`.

Deprecations
------------

Each of these deprecations is removed in 4.0. Fix them while you are on 3.10, where the old and the new
way both work: the deprecations are listed in the profiler, in the logs, and by the PHPUnit bridge.

Content Security Policy
~~~~~~~~~~~~~~~~~~~~~~~

* Scripts and styles sharing a single nonce is deprecated: 4.0 gives them distinct nonces, and accepts
  ``csp_nonce('script')`` on scripts and ``csp_nonce('style')`` on styles only. A response that asks for
  both nonces triggers the deprecation. Check that each element, and each library you give a nonce, gets
  the nonce of its kind: in 4.0 a ``<style>`` or ``<link>`` element carrying the script nonce is blocked,
  and so is a style injected by a library that was given the script nonce. Turbo is such a library: give
  its ``<meta name="csp-nonce">`` the style nonce. Then set ``csp.nonce.shared`` to ``false``. 4.0 still
  accepts this value, which changes nothing there, so the configuration works unchanged; a later 4.x
  version deprecates the option. Setting ``csp.nonce.shared`` to ``true`` is deprecated, as 4.0 refuses
  it: remove the option until your nonces are ready. See :doc:`/csp-inline-scripts`.
* The ``browser_adaptive`` option of ``csp.enforce`` and ``csp.report`` is deprecated. Remove it from your
  configuration, whatever its value: browsers ignore the directives they do not support, so every browser
  can get the whole policy.
* The user agent parsers, which only served ``browser_adaptive``, are deprecated: the classes of the
  ``Nelmio\SecurityBundle\UserAgent`` namespace (``UserAgentParser``, ``UserAgentParserInterface``,
  ``UAFamilyParser``, ``UAFamilyParserInterface`` and ``PsrCacheUAFamilyParser``), the
  ``nelmio_security.ua_parser`` and ``nelmio_security.ua_parser.ua_php`` services, and the
  ``PolicyManager`` class (see below). Remove the parser you declared for ``browser_adaptive.parser``.
* The ``PolicyManager`` class and the ``nelmio_security.policy_manager`` service are deprecated: every
  browser gets the whole policy, so there is nothing left to choose. If you build a policy yourself,
  leave the policy manager out: ``new DirectiveSet()``, ``DirectiveSet::fromConfig($config, $kind)``,
  ``new ConfigurationDirectiveSetBuilder($config, $kind)`` and
  ``ConfigurationDirectiveSetBuilder::create($config, $kind)``. Passing one as their first argument is
  deprecated.
* Passing a user agent parser to ``BrowserBugsNoiseDetector`` is deprecated, and so is the
  ``nelmio_security.ua_parser.ua_php.provider`` service: they only served to recognize the reports of
  Firefox 48 and older. 4.0 no longer requires ``ua-parser/uap-php``: if your application uses it,
  require it in its ``composer.json``.
* Reading a request of more than 1 MiB (``Report::MAX_BODY_LENGTH``) on the report endpoint, or with
  ``Report::allFromRequest()`` and ``Report::fromRequest()``, is deprecated: 4.0 answers it with a ``413``
  status code, without reading it. 1 MiB leaves room for a batch of 100 reports of 10 kB each. The limit
  of the web server comes first: keep one there.
* Keeping a report sent to ``report-uri`` as the client sent it is deprecated: 4.0 only keeps the fields
  the specification defines, when they have the expected type, and cuts their values at 8192 bytes. The
  deprecation is triggered when a report holds something 4.0 drops or cuts. Set
  ``csp.report_endpoint.known_fields_only`` to ``true`` to get the behavior of 4.0. 4.0 still accepts this
  value, which changes nothing there, so the configuration works unchanged; a later 4.x version deprecates
  the option. Setting ``csp.report_endpoint.known_fields_only`` to ``false`` is deprecated, as 4.0 refuses
  it: remove the option instead. If you call ``Report::allFromRequest()`` or ``Report::fromRequest()``
  yourself, pass ``true`` as their second argument; 4.0 removes this argument, and the fourth one of the
  ``ContentSecurityPolicyController`` constructor. See :doc:`/csp-reporting`.
* The ``plugin-types`` and ``prefetch-src`` directives are deprecated: they left the specification.
  Remove them, and restrict plugins with ``object-src``.
* The ``block-all-mixed-content`` directive is deprecated: browsers now block or upgrade mixed content on
  their own. Remove it, or use ``upgrade-insecure-requests``.
* 4.0 refuses the names of these three directives in ``DirectiveSet::setDirective()``,
  ``setDirectives()`` and ``getDirective()``, whatever the value: setting one to an empty value or to
  ``false``, or reading one, is deprecated too. Remove these calls from the code that changes the policy.
* The ``'unsafe-allow-redirects'`` keyword is deprecated, and will not be quoted anymore in 4.0: it
  belonged to the ``navigate-to`` directive, which left the specification. Remove it from your source
  lists.
* The ``compat_headers`` option is deprecated: 4.0 no longer sends the ``X-Content-Security-Policy``
  header, which only Internet Explorer 10 and 11, and Firefox before version 23, read. Remove the option
  from your configuration, whatever its value: until 4.0 the header is sent, and current browsers ignore
  it. The ``$compatHeaders`` argument of the ``ContentSecurityPolicyListener`` constructor is removed in
  4.0 as well: if you build the listener yourself, the arguments that follow it move up one position. Its
  last argument, ``$sharedNonce``, is removed in 4.0 too.
* Setting a directive that takes a value to ``true``, with ``DirectiveSet::setDirective()`` or
  ``setDirectives()``, is deprecated: the directive is sent without a value, as in 3.9, and 4.0 throws an
  exception instead. A source list without a value allows nothing: set it to ``'none'``. The same goes
  for ``report-to: true`` in the configuration: set ``report-to`` to the name of a reporting endpoint.
  ``sandbox: true`` and the directives that take no value, such as ``upgrade-insecure-requests``, are
  not concerned.
* A ``;``, a ``,`` or a line break in the value of a directive is deprecated, in the configuration and
  with ``DirectiveSet::setDirective()`` or ``setDirectives()``: the value is sent as it is, as in 3.9, and
  4.0 refuses it. A ``;`` starts another directive and a ``,`` another policy, so a value built from data
  you do not control, such as the host of a tenant, could add directives of its own. Set each directive
  on its own, and percent-encode these characters in a URL (``%3B`` and ``%2C``).
* Passing a signature that holds anything but letters, digits, ``+``, ``/``, ``=``, ``-`` and ``_`` to
  ``ContentSecurityPolicyListener::addSha()`` is deprecated: the signature is sent as it is, as in 3.9, and
  4.0 refuses it. A signature is sent between quotes, so one that holds a quote could add sources or
  directives of its own. The hashes the bundle computes, and the ones of the ``cspscript`` and ``cspstyle``
  tags, are not concerned.
* The ``$tag`` argument of the ``Nelmio\SecurityBundle\Twig\Node\CSPNode`` constructor, its third one, is
  removed in 4.0, which requires Twig 3.21: Twig sets the tag of a node itself since version 3.12, and the
  bundle already ignores the argument with these versions. If you build this node yourself, the arguments
  that follow it move up one position. Nothing reports this one at runtime.
* In 4.0, ``ConfigurationDirectiveSetBuilder::buildDirectiveSet()``, the
  ``nelmio_security.directive_set_builder.enforce`` and ``nelmio_security.directive_set_builder.report``
  services, returns a copy of the configured policy at each call, instead of the one object shared by
  every request. A decorator that changes a copy works the same in both versions. A change made to the
  object it returns without copying it, to alter the policy of every request, is lost in 4.0: make it in
  a decorator, at each call, see :doc:`/content-security-policy`. Nothing reports this one at runtime.

Clickjacking
~~~~~~~~~~~~

* The ``ALLOW-FROM`` value of the ``clickjacking.paths`` options is deprecated, and 4.0 refuses it:
  browsers ignore an ``X-Frame-Options`` header holding it, so any site can display these pages in a
  frame. Set these paths to ``ALLOW``, and list the sites allowed to frame them in the
  ``frame-ancestors`` directive of the Content Security Policy. See :doc:`/clickjacking`.

Permissions Policy
~~~~~~~~~~~~~~~~~~

* The ``interest_cohort`` directive is deprecated: it controlled FLoC, an experiment Chrome ended in
  2021, and browsers now report it as an unrecognized feature. Remove it from your configuration,
  whatever its value.
* The ``browsing_topics`` and ``attribution_reporting`` directives are deprecated: they control the
  Topics and Attribution Reporting APIs, which Google retired with the other Privacy Sandbox APIs. Chrome
  is removing them, and the other browsers never implemented them. Remove them from your configuration,
  whatever their value.
* An allowlist holding a value that is neither ``*``, ``self``, ``src`` nor an origin starting with
  ``http://`` or ``https://`` is deprecated, and so is an origin holding a space, a quote or a backslash:
  4.0 refuses them. Until then such a list is accepted as soon as one of its values is valid, and the
  other ones are sent between quotes, where browsers ignore them.

Cross-Origin Isolation
~~~~~~~~~~~~~~~~~~~~~~

* A ``report_to`` name holding a space, a quote, a backslash or a character that is not printable ASCII
  is deprecated, and so is an empty one: 4.0 refuses them. The name is sent between quotes in the header,
  where these characters end it or make browsers ignore the header.

Security check
~~~~~~~~~~~~~~

* Ignoring the ``xss_protection.enabled`` or ``framing.allow_from`` check of ``nelmio:security:check``,
  or the ``xss_protection`` group, is deprecated: 4.0 removes these checks, with the deprecated
  ``xss_protection`` option and ``ALLOW-FROM`` value they look at, and refuses to ignore a check it does
  not know. Remove these ``--ignore`` options from the scripts that run the command. The command also
  writes the deprecation to its error output, which leaves the JSON format readable.

Deprecations of earlier versions
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

These were deprecated before 3.10, and are removed in 4.0 as well:

* The ``xss_protection`` option (deprecated since 3.4), the ``XssProtectionListener`` class and the
  ``nelmio_security.xss_protection_listener`` service. Remove the option: browsers ignore the
  ``X-XSS-Protection`` header. Use a :doc:`Content Security Policy </content-security-policy>` that does
  not allow ``'unsafe-inline'`` scripts.
* Passing a ``DirectiveSet`` to the constructor of ``ContentSecurityPolicyListener`` (deprecated since
  3.5): pass a ``DirectiveSetBuilderInterface``. The ``getReport()`` and ``getEnforcement()`` methods of
  the listener are deprecated as well (since 3.5, and reported at runtime since 3.10): decorate the
  ``nelmio_security.directive_set_builder.enforce`` or ``nelmio_security.directive_set_builder.report``
  service to change the policy, see :doc:`/content-security-policy`.
