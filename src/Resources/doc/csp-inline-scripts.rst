Content Security Policy: Inline Scripts and Styles
==================================================

What it protects against
------------------------

To the browser, an inline script you wrote and a script an attacker injected in the same page look the
same. A policy that allows ``'unsafe-inline'`` runs both, so it no longer protects against
:doc:`cross-site scripting </content-security-policy>`.

Hashes and nonces tell them apart without ``'unsafe-inline'``:

* A **hash** of the content of each of your inline scripts and styles is added to the policy. The browser
  only runs an inline script whose content matches one of these hashes: an injected script, or one of
  yours that was tampered with, does not match.
* A **nonce** is a random value generated for each response, added to the policy and to the ``nonce``
  attribute of your ``<script>`` and ``<style>`` elements. The browser only runs the elements carrying it.
  An attacker who injects markup cannot know the nonce of the response in advance.

The ``level1_fallback`` option adds ``'unsafe-inline'`` next to the hashes and nonces for the browsers
that only know CSP Level 1. Browsers that support hashes and nonces ignore ``'unsafe-inline'`` when one
of them is present, but the old ones run every inline script: turn the option off if you do not need to
support them.

The option belongs to each policy. A policy left out of the configuration, ``report`` when only ``enforce``
is configured for instance, has no option to turn off: when your code gives it directives at runtime, it
gets the fallback, as a configured policy does by default. Before 3.9.1 such a policy never got it, so its
header gains ``'unsafe-inline'`` next to its hashes and nonces when you upgrade.

Message digest for inline script handling
-----------------------------------------

If you want to disable ``'unsafe-inline'`` on ``script-src`` or ``style-src``
(recommended), Nelmio Security Bundle comes out of the box with message digest
functionality. Twig is natively supported.

You can configure the algorithm used for message digest in the configuration.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            hash:
                algorithm: sha512 # default is sha256, available are sha256, sha384 and sha512
            enforce:
                # Provides compatibility with CSP level 1 (old / non-yet-compatible browsers) when using CSP level 2
                # features likes hash and nonce. It adds a 'unsafe-inline' source to a directive whenever a nonce or hash
                # is used.
                # From RFC: " If 'unsafe-inline' is not in the list of allowed style sources, or if at least one
                #             nonce-source or hash-source is present in the list of allowed style sources "
                # See https://www.w3.org/TR/CSP2/#directive-style-src and https://www.w3.org/TR/CSP2/#directive-script-src
                level1_fallback: true
                default-src: ['self']

In your Twig template use the ``cspscript`` and ``cspstyle`` tags to automatically
compute the message digest and insert it in your headers.

.. code-block:: html+twig

    {% cspscript %}
    <script>
        window.api_key = '{{ api_key }}';
    </script>
    {% endcspscript %}

    {# ... #}

    {% cspstyle %}
    <style>
        body {
            background-color: '{{ bgColor }}';
        }
    </style>
    {% endcspstyle %}

If you're not using Twig, you can use message digest with the
``ContentSecurityPolicyListener``, it will automatically compute the message
digest and add it to the response CSP header::

    $listener->addScript("<script>
        window.api_key = '{{ api_key }}';
    </script>");


    $listener->addStyle("<style>
        body {
            background-color: '{{ bgColor }}';
        }
    </style>");

In order to inject ``ContentSecurityPolicyListener`` in a service, it needs to be manually configured:

.. code-block:: yaml

    # config/services.yaml
    services:
        App\CustomService:
            arguments:
                - '@nelmio_security.csp_listener'

Nonce for inline script handling
--------------------------------

Content-Security-Policy specification also proposes a nonce implementation for
inlining. Nelmio Security Bundle comes out of the box with nonce functionality.
Twig is natively supported.

In your Twig template use the ``csp_nonce`` function to access the nonce for the
current request and add it to the response CSP header. If you do not request a
nonce, nonce will not be generated.

.. code-block:: html+twig

    <script nonce="{{ csp_nonce('script') }}">
        window.api_key = '{{ api_key }}';
    </script>

    {# ... #}

    <style nonce="{{ csp_nonce('style') }}">
        body {
            background-color: '{{ bgColor }}';
        }
    </style>

If you're not using Twig, you can use nonce functionality with the ``ContentSecurityPolicyListener``::

    // generates a nonce at first time, returns the same nonce once generated
    $listener->getNonce('script');
    // or
    $listener->getNonce('style');
