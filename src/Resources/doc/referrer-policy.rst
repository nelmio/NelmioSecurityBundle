Referrer Policy
===============

What it protects against
------------------------

When the user follows a link, submits a form, or when a page loads an image, a script or a frame, the
browser tells the destination where the request comes from, in the ``Referer`` header. By default that is
the URL of the page, and URLs often hold what should stay private: a password reset or invitation token,
the identifier of a document or an order, search terms, the path of an admin page. Every site your pages
link to or load resources from receives it, and so do the analytics and advertising scripts of these sites.

The ``Referrer-Policy`` header limits what the browser sends:

===================================  =====================================================================================
Policy                               What other sites receive
===================================  =====================================================================================
``no-referrer``                      Nothing, and neither does your own site
``same-origin``                      Nothing; your own site still receives the full URL
``strict-origin``                    The origin only (``https://example.com/``), and nothing when going from HTTPS to HTTP
``strict-origin-when-cross-origin``  Same as ``strict-origin``; your own site still receives the full URL
``origin``                           The origin only, even over HTTP
``origin-when-cross-origin``         The origin only, even over HTTP; your own site still receives the full URL
``no-referrer-when-downgrade``       The full URL, unless going from HTTPS to HTTP
``unsafe-url``                       The full URL, always, even over HTTP
===================================  =====================================================================================

The last two leak the full URL to every other site, and ``unsafe-url`` also sends it in clear over HTTP.

Configuration
-------------

Adds ``Referrer-Policy`` header to control the ``Referer`` header that is added
to requests made from your site, and for navigations away from your site by browsers.

You can specify multiple `referrer policies`_. The order of the policies is
important. Browser will choose only the last policy they understand. For
example older browsers don't understand the ``strict-origin-when-cross-origin``
policy. A site can specify a ``no-referrer`` policy followed by a
``strict-origin-when-cross-origin`` policy: older browsers will ignore the
unknown ``strict-origin-when-cross-origin`` value and use ``no-referrer``,
while newer browsers will use ``strict-origin-when-cross-origin`` because it is
the last to be processed.

These are the valid referrer policies:

* `no-referrer <https://www.w3.org/TR/referrer-policy/#referrer-policy-no-referrer>`_
* `no-referrer-when-downgrade <https://www.w3.org/TR/referrer-policy/#referrer-policy-no-referrer-when-downgrade>`_
* `same-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-same-origin>`_
* `origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-origin>`_
* `strict-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-strict-origin>`_
* `origin-when-cross-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-origin-when-cross-origin>`_
* `strict-origin-when-cross-origin <https://www.w3.org/TR/referrer-policy/#referrer-policy-strict-origin-when-cross-origin>`_
* `unsafe-url <https://www.w3.org/TR/referrer-policy/#referrer-policy-unsafe-url>`_
* `an empty string <https://www.w3.org/TR/referrer-policy/#referrer-policy-empty-string>`_

For better security of your site please use ``no-referrer``, ``same-origin``,
``strict-origin`` or ``strict-origin-when-cross-origin``.

When ``policies`` is left out, the header is ``no-referrer, no-referrer-when-downgrade``: browsers apply
``no-referrer-when-downgrade``, which sends the full URL to every other site reached over HTTPS. Set
``policies`` to one of the values above.

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        referrer_policy:
            enabled: true
            policies:
                - 'no-referrer'
                - 'strict-origin-when-cross-origin'

A ``Referrer-Policy`` header already set on the response is left untouched, so a controller can give one
page another policy, such as ``no-referrer`` on a page whose URL holds a token. Before 3.10, the configured
policy replaced it.

Changing the header of a response
---------------------------------

.. versionadded:: 3.10

    The ``#[ReferrerPolicy]`` attribute and the ``setReferrerPolicy()`` method of the ``SecurityHeaders``
    service were introduced in 3.10.

A page whose URL holds a token, such as a password reset page, should not send it to the sites it loads
resources from. Give it another policy with an attribute on its controller, a class or a method:

.. code-block:: php

    use Nelmio\SecurityBundle\Attribute\ReferrerPolicy;

    #[ReferrerPolicy('no-referrer')]
    public function resetPassword(string $token): Response
    {
        // ...
    }

Or with the ``Nelmio\SecurityBundle\SecurityHeaders`` service, when the policy depends on the request:

.. code-block:: php

    $securityHeaders->setReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin']);

Both take a policy or a list of policies, as the ``policies`` option, and replace the configured header.
The attribute of the method replaces that of the class, and the last call of the service wins.

.. note::

    Symfony reads the attributes of controllers from 6.2 on. On Symfony 5.4 to 6.1, a controller carrying
    the attribute throws a ``LogicException``: call the service instead. PHP 7.4 reads attributes as
    comments, and ignores them.

The change is not applied when ``referrer_policy`` is not enabled, or when the response already carries a
``Referrer-Policy`` header. The :doc:`profiler </web-profiler>` lists the changes made for each response,
and why one was not applied.

.. _`referrer policies`: https://www.w3.org/TR/referrer-policy/#referrer-policies
