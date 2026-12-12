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
``ContentSecurityPolicyListener``, which is autowirable. It will automatically compute the
message digest and add it to the response CSP header::

    $listener->addScript("<script>
        window.api_key = '{{ api_key }}';
    </script>");


    $listener->addStyle("<style>
        body {
            background-color: '{{ bgColor }}';
        }
    </style>");

.. caution::

    The digest is computed on the rendered content, variables included: whatever ends up between the tags
    is allowed to run. The policy therefore does not protect against a value injected into such a block.
    Only print values you control there, encode them for JavaScript or CSS (``{{ value|json_encode|raw }}``,
    ``{{ value|e('js') }}``, ``{{ value|e('css') }}``), or pass the data in an attribute of an HTML element
    and read it from a static script.

Nonce for inline script handling
--------------------------------

Content-Security-Policy specification also proposes a nonce implementation for
inlining. Nelmio Security Bundle comes out of the box with nonce functionality.
Twig is natively supported.

In your Twig template use the ``csp_nonce`` function to access the nonce for the
current request and add it to the response CSP header. If you do not request a
nonce, nonce will not be generated.

``csp_nonce('script')`` is added to ``script-src`` and ``csp_nonce('style')`` to ``style-src``. By
default, as before 3.10, scripts and styles share a single nonce: both calls return the same value, so a
nonce exposed in a ``<style>`` element can be used to run a script. Give them distinct nonces with the
``shared`` option:

.. versionadded:: 3.10

    The ``shared`` option was introduced in 3.10.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            nonce:
                shared: false

A nonce of one kind is then not accepted on the other kind of element. Before you set the option, check
that each element carries the nonce of its kind, and that each library you give a nonce gets the right
one: a library that puts the nonce it was given on the styles it injects needs the style nonce.

.. caution::

    Sharing the nonce is deprecated since 3.10: 4.0 always gives scripts and styles distinct nonces, and
    only accepts ``false`` for the ``shared`` option. A response that asks for both nonces while they are
    shared triggers a deprecation, and so does setting ``shared`` to ``true``: leave the option out to keep
    the shared nonce until 4.0.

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

If you're not using Twig, you can use nonce functionality with the ``SecurityHeaders`` service, which is
autowirable::

    use Nelmio\SecurityBundle\SecurityHeaders;

    class MyService
    {
        public function __construct(private SecurityHeaders $securityHeaders)
        {
        }

        public function __invoke(): string
        {
            // generates the script nonce at first time, returns the same nonce once generated
            return $this->securityHeaders->getCspNonce('script');
            // or
            // return $this->securityHeaders->getCspNonce('style');
        }
    }

The ``getNonce()`` method of the ``ContentSecurityPolicyListener``, also autowirable, returns the same
nonce.

``NonceGeneratorInterface`` and ``ShaComputerInterface`` are autowirable as well, should you need to
generate a nonce or a hash outside of the current response.

.. caution::

    A nonce protects a page as long as it cannot be guessed, so it must change with each response. A
    response stored by a shared cache (a reverse proxy, a CDN, the Symfony HTTP cache) is served with the
    same nonce to every visitor, in its markup and in its header: do not let such a cache store the pages
    that use ``csp_nonce()``, or use the message digests above for them, which do not change.

.. versionadded:: 3.10

    ``ContentSecurityPolicyListener``, ``NonceGeneratorInterface`` and ``ShaComputerInterface`` are
    autowirable since 3.10. Like the other CSP services, they only exist when ``csp`` is enabled. The
    ``SecurityHeaders`` service, introduced in 3.10, always exists: without a policy, ``getCspNonce()``
    returns a nonce that no header carries.

With Webpack Encore, add the nonce to the tags rendered by ``encore_entry_script_tags()`` and
``encore_entry_link_tags()`` from a listener on its ``RenderAssetTagEvent``:

.. code-block:: php

    namespace App\EventListener;

    use Nelmio\SecurityBundle\EventListener\ContentSecurityPolicyListener;
    use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
    use Symfony\WebpackEncoreBundle\Event\RenderAssetTagEvent;

    #[AsEventListener]
    final class EncoreNonceListener
    {
        public function __construct(private ContentSecurityPolicyListener $cspListener)
        {
        }

        public function __invoke(RenderAssetTagEvent $event): void
        {
            if ($event->isScriptTag()) {
                $event->setAttribute('nonce', $this->cspListener->getNonce('script'));
            } elseif ($event->isLinkTag()) {
                $event->setAttribute('nonce', $this->cspListener->getNonce('style'));
            }
        }
    }

All the script tags of a response get the same nonce, and all its link tags get the style nonce.

Reusing the nonces across Turbo visits
--------------------------------------

.. versionadded:: 3.10

    The ``request_headers`` option was introduced in 3.10.

Turbo Drive and Turbo Frames fetch the next page and insert it into the current document. The policy of
a document does not change once it is loaded, so the scripts and styles of the inserted page must carry
the nonces of the first page, not new ones.

Have the responses reuse the nonces the page sends back in two request headers:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        csp:
            nonce:
                shared: false
                request_headers:
                    script: X-CSP-Script-Nonce
                    style: X-CSP-Style-Nonce

No header is read by default. Each one is optional: a usage without a header gets a new nonce for each
response. The two headers must be valid header names, and differ from each other. They need distinct
nonces for scripts and styles: the configuration refuses them unless ``shared`` is ``false``.

Turbo puts the nonce of ``<meta name="csp-nonce">`` on the stylesheet of its progress bar, and on the
scripts that carry no nonce of their own: give it the style nonce, and keep the script nonce in a second
meta tag. Put the nonces in the ``nonce`` attribute, never in ``content``: browsers hide the ``nonce``
attribute from the page, not ``content``, which a style injected into the page can read.

.. code-block:: html+twig

    <meta name="csp-nonce" nonce="{{ csp_nonce('style') }}">
    <meta name="csp-script-nonce" nonce="{{ csp_nonce('script') }}">

.. caution::

    Never give ``<meta name="csp-nonce">`` the script nonce: Turbo would put it on every script of an
    inserted page that carries no nonce, including a script injected into the page, which a full page
    load blocks.

Then send both nonces back with every request Turbo makes. Browsers also hide the nonces from the copy
of the page Turbo keeps in its cache, so on a page rendered from that cache (a preview, or the back
button), Turbo would give each script the nonce of the meta tag: write back the nonce each script was
loaded with, which the browser still knows:

.. code-block:: javascript

    document.addEventListener('turbo:before-fetch-request', (event) => {
        const headers = event.detail.fetchOptions.headers;
        const scriptNonce = document.querySelector('meta[name="csp-script-nonce"]')?.nonce;
        const styleNonce = document.querySelector('meta[name="csp-nonce"]')?.nonce;

        if (scriptNonce) {
            headers['X-CSP-Script-Nonce'] = scriptNonce;
        }
        if (styleNonce) {
            headers['X-CSP-Style-Nonce'] = styleNonce;
        }
    });

    document.addEventListener('turbo:before-render', (event) => {
        event.detail.newBody.querySelectorAll('script').forEach((script) => {
            if (script.nonce && !script.getAttribute('nonce')) {
                script.setAttribute('nonce', script.nonce);
            }
        });
    });

Scripts and styles keep distinct nonces, and a full page load, which sends no header, gets new ones. A
header is only reused when it holds a base64 nonce of at least 128 bits: any other value is ignored, and
the response gets a new nonce. A response varies on the headers of the nonces it uses
(``Vary: X-CSP-Script-Nonce, X-CSP-Style-Nonce``), so that a cache does not serve markup rendered with
the nonces of one page to another.

Responses Carrying a Dump
-------------------------

.. versionadded:: 3.10

    Responses carrying a dump are sent without a policy since 3.10.

The output of ``dump()`` is made of inline scripts and styles, which any policy worth setting
blocks, leaving an unstyled dump with no working toggles. When the ``DebugBundle`` is installed and
a response carries at least one dump, the bundle therefore sends that response without a policy,
the same way the web profiler drops its own.

This only ever happens where ``data_collector.dump`` exists, which is your development environment.
