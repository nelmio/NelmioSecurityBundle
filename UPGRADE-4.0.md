# Upgrade from 3.x to 4.0

## Requirements

* PHP 8.4 or newer is required.
* Symfony 7.4 or 8.x is required: support for Symfony 5.4 and 6.4 has been dropped.

## Content Security Policy

* The `browser_adaptive` option of `csp.enforce` and `csp.report` has been removed. Remove it from your
  configuration, whatever its value: every browser now gets the whole policy, and ignores the directives it does
  not support.
* The `Nelmio\SecurityBundle\UserAgent` namespace has been removed: `UserAgentParser`,
  `UserAgentParserInterface`, `UAFamilyParser`, `UAFamilyParserInterface` and `PsrCacheUAFamilyParser`. A parser
  declared for `browser_adaptive.parser` can be removed as well.
* The `nelmio_security.ua_parser` and `nelmio_security.ua_parser.ua_php` services have been removed.
* The constructor of `PolicyManager` has no argument any more.
