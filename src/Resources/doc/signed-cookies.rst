Signed Cookies
==============

What it protects against
------------------------

Cookies are stored by the browser, so the user can change their value. A signed cookie carries a
signature, computed from its value with a secret that only your server knows. When the value has been
changed, the signature no longer matches, and the bundle removes the cookie from the request before your
application reads it.

Sign the cookies whose value your application trusts without checking it otherwise, for instance a
preference that changes what a page shows or does.

Signing does not hide anything: the cookies are not encrypted, and their content stays visible to the
user. Do not store secrets in them.

Configuration
-------------

Ideally you should explicitly specify which cookies to sign. The reason for this
is simple. Cookies are sent with each request. Signatures are often longer than
the cookie values themselves, so signing everything would just needlessly slow
down your app and increase bandwidth usage for your users.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            names: [test1, test2]

However, for simplicity reasons, and to start with a high security and optimize
later, you can specify ``*`` as a cookie name to have all cookies signed automatically.
``['*']`` is also the default of ``names``: a ``signed_cookie`` configuration that leaves ``names``
out, one that only sets ``secret`` for instance, signs every cookie, the session cookie included.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            names: ['*'] # Beware: Login won't work if all cookies are signed.

.. caution::

    Do not sign the session cookie: users can no longer log in once it is signed. This is what
    happens with ``*``, the default of ``names``, which includes it, and when you list its name
    explicitly (``PHPSESSID`` by default, or the value of the ``framework.session.name`` option). If
    your application relies on the session, list the cookies to sign by name and leave the session
    cookie out.

Additional, optional configuration settings:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            secret: this_is_very_secret # defaults to the %kernel.secret% parameter
            hash_algo: sha512 # defaults to sha256, see ``hash_hmac_algos()`` for available algorithms
            separator: '.' # separates the value from its signature in the cookie, defaults to .

Upgrading the Hash Algorithm
----------------------------

With advancements in computational power and security research, upgrading to more secure hashing algorithms is
essential for maintaining application security. However, simply changing the ``hash_algo`` value could break existing
cookies. To facilitate a smooth transition, this bundle offers a ``legacy_hash_algo`` option. If your application
currently uses ``sha256`` and you wish to upgrade to the more secure ``sha3-256`` algorithm, set ``legacy_hash_algo``
to ``sha256`` and ``hash_algo`` to ``sha3-256``.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            hash_algo: sha3-256
            legacy_hash_algo: sha256

.. caution::

    The `legacy_hash_algo` option can expose your application to downgrade attacks and should only be used temporarily
    for backward compatibility.

Signature Format
----------------

The signature of a cookie is computed with a key derived from the secret and from the name of the cookie. A signed
value is therefore only valid for the cookie it was issued for, and it cannot be reused as a signature by another
component relying on the same secret (``kernel.secret`` by default). The secret must not be empty.

Cookies signed by older versions of this bundle used the secret directly and were not bound to their name: they are
no longer accepted, which means they are dropped once after upgrading. To keep accepting them during a transition
period, enable ``accept_legacy_signatures``. New cookies are always signed with the current format.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        signed_cookie:
            accept_legacy_signatures: true

.. caution::

    While ``accept_legacy_signatures`` is enabled, a value signed in the old format is accepted for any signed cookie.
    Disable it once the old cookies have expired.

If you replace the ``nelmio_security.signer`` service with your own, implement
``Nelmio\SecurityBundle\Signer\CookieSignerInterface`` in addition to ``SignerInterface`` to have the cookie name
taken into account; otherwise the listener falls back to ``SignerInterface``, which does not know the cookie name.

Cookie Names
------------

PHP replaces ``.`` and spaces with ``_`` in the names of ``$_COOKIE``: a cookie named ``app.locale`` is read as
``app_locale``. The bundle checks the signature against the name the browser sent in the ``Cookie`` header, so such a
cookie is still verified; read it under the name PHP gives it (``$request->cookies->get('app_locale')``). A cookie that
PHP renames to the name of a signed cookie is removed: a script can set a cookie named ``..Http-sid``, which PHP reads
as ``__Http-sid``, but it does not pass for the ``__Http-sid`` cookie, even with a value signed for it.

On HTTPS, give the signed cookies a name prefix. The browser refuses a cookie with a prefixed name unless it is set
with the attributes the prefix requires, and the bundle keeps these attributes when it signs the cookie:

* ``__Host-Http-``, the strictest: neither a script nor another subdomain can set the cookie. It requires
  ``Secure``, ``HttpOnly``, ``Path=/`` and no ``Domain``;
* ``__Host-``: another subdomain cannot set the cookie, a script can read and set it. It requires ``Secure``,
  ``Path=/`` and no ``Domain``;
* ``__Http-``: a script cannot set the cookie, which can be shared with subdomains. It requires ``Secure`` and
  ``HttpOnly``;
* ``__Secure-``: it requires ``Secure`` only.

Every prefix requires ``Secure``: a site served over plain HTTP cannot use them and keeps names without a prefix.
Browsers that do not support a prefix treat it as part of an ordinary name.
