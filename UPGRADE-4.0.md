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
* The `plugin-types`, `prefetch-src` and `block-all-mixed-content` directives, deprecated in 3.10, have been
  removed: they are not part of the Content Security Policy specification any more, or are obsolete. Remove them
  from `csp.enforce` and `csp.report`, whatever their value: the configuration now rejects them, and
  `DirectiveSet::setDirective()` throws an `InvalidArgumentException` for these names. Use `object-src` to
  restrict plugins and `upgrade-insecure-requests` to deal with mixed content.
* The `unsafe-allow-redirects` keyword is not quoted automatically any more: it belonged to the `navigate-to`
  directive, which was removed from the specification. Remove it from your source lists.

## XSS Protection

* The `xss_protection` option, deprecated since 3.4, has been removed, and the `X-XSS-Protection` header is no
  longer sent. Remove the option from your configuration: current browsers ignore this header, and a
  Content Security Policy that does not allow `'unsafe-inline'` scripts replaces it.
* The `Nelmio\SecurityBundle\EventListener\XssProtectionListener` class and the
  `nelmio_security.xss_protection_listener` service have been removed.

## Signed Cookies

* `signed_cookie.hash_algo` keeps `sha256` as its default value, and leaving it out no longer triggers a
  deprecation. The deprecation added in 3.4 announced a change of this default in 4.0: it does not happen, because
  cookies are signed with HMAC-SHA256, which remains sound, and changing the default would invalidate every cookie
  signed so far. To use another algorithm, set `hash_algo` and keep the previous one in `legacy_hash_algo` while
  the cookies it signed expire.
