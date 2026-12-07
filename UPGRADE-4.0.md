# Upgrade from 3.x to 4.0

## Requirements

* PHP 8.4 or newer is required.
* Symfony 7.4 or 8.x is required: support for Symfony 5.4 and 6.4 has been dropped.

## Content Security Policy

* The constructor of `ContentSecurityPolicyListener` only accepts `DirectiveSetBuilderInterface` instances for its
  first two arguments: passing a `DirectiveSet`, deprecated since 3.5, is no longer possible. The internal
  `LegacyDirectiveSetBuilder` class has been removed.
* The `getReport()` and `getEnforcement()` methods of `ContentSecurityPolicyListener`, deprecated since 3.5, have
  been removed. Decorate the `nelmio_security.directive_set_builder.report` or
  `nelmio_security.directive_set_builder.enforce` service to change the policy, as described in the documentation.
* The `browser_adaptive` option of `csp.enforce` and `csp.report` has been removed. Remove it from your
  configuration, whatever its value: every browser now gets the whole policy, and ignores the directives it does
  not support.
* The `Nelmio\SecurityBundle\UserAgent` namespace has been removed: `UserAgentParser`,
  `UserAgentParserInterface`, `UAFamilyParser`, `UAFamilyParserInterface` and `PsrCacheUAFamilyParser`. A parser
  declared for `browser_adaptive.parser` can be removed as well.
* The `nelmio_security.ua_parser` and `nelmio_security.ua_parser.ua_php` services have been removed.
* The constructor of `PolicyManager` has no argument any more.

## XSS Protection

* The `xss_protection` option, deprecated since 3.4, has been removed, and the `X-XSS-Protection` header is no
  longer sent. Remove the option from your configuration: current browsers ignore this header, and a
  Content Security Policy that does not allow `'unsafe-inline'` scripts replaces it.
* The `Nelmio\SecurityBundle\EventListener\XssProtectionListener` class and the
  `nelmio_security.xss_protection_listener` service have been removed.
