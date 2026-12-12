Permissions Policy
==================

What it protects against
------------------------

A page, and every frame it embeds, can ask the browser for powerful features: the camera, the
microphone, the location of the user, payments, the devices plugged into the computer. An injected
script, or a third-party frame such as an ad, a widget or an embedded video, can use the features your
page is allowed to use, to spy on the user or to show a prompt that seems to come from your site.

The ``Permissions-Policy`` header turns off the features you do not use, for your pages and for the
frames they embed: they can no longer be requested at all, whoever asks. A feature disabled with ``[]``
stays disabled even if a frame is embedded with an ``allow`` attribute.

The directives below cover the riskiest features:

* Recording the user, or capturing their screen: ``camera``, ``microphone``, ``display_capture``,
  ``speaker_selection``, ``captured_surface_control``.
* Tracking where the user is: ``geolocation``.
* Sensor data used to fingerprint the user, or to infer what they do or type: ``accelerometer``,
  ``gyroscope``, ``magnetometer``, ``ambient_light_sensor``, ``compute_pressure``, ``xr_spatial_tracking``.
* Access to the devices connected to the computer of the user: ``usb``, ``serial``, ``hid``,
  ``bluetooth``, ``midi``.
* Payment requests and credential prompts shown by a frame on behalf of your site: ``payment``,
  ``publickey_credentials_create``, ``publickey_credentials_get``, ``identity_credentials_get``,
  ``otp_credentials``.
* Cross-site tracking: ``storage_access``.
* Fake browser interfaces, drawn in full screen or in windows the page places, used for phishing:
  ``fullscreen``, ``window_management``, ``picture_in_picture``.
* Knowing when the user is away from their computer: ``idle_detection``.
* Fingerprinting the user from the fonts installed on their computer: ``local_fonts``.

The other features carry fewer risks. Disable those you do not use as well: what is disabled cannot be
abused.

Configuration
-------------

The ``Permissions-Policy`` header allows you to control which web platform features
can be used in the browser. This helps prevent malicious third-party content from
accessing sensitive APIs like camera, microphone, or geolocation.

Basic configuration:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        permissions_policy:
            enabled: true
            policies:
                fullscreen: default           # Use the default allowlist of the fullscreen directive
                camera: []                    # Disable camera for all origins
                microphone: ['self']          # Allow microphone for same origin only
                geolocation: ['*']            # Allow geolocation for all origins
                payment: ['self', 'https://payments.example.com']

The above configuration would generate the following header:

.. code-block:: text

    Permissions-Policy: fullscreen=(self), camera=(), microphone=(self), geolocation=(*), payment=(self "https://payments.example.com")

A ``Permissions-Policy`` header already set on the response is left untouched, so a controller can give
one page another policy, such as ``camera=(self)`` on a video call page. The header it sets replaces the
whole configured policy: list every feature in it, or change the features one by one as described in
`Changing the header of a response`_. Before 3.10, the configured policy replaced it.

Supported directive values:

* ``~`` or ``null`` to disable the directive entirely (default)
* ``default`` to use the default allowlist of the directive, as defined in the `permissions policy`_ specification
* ``[]`` or empty array - Disallows the feature for all origins
* ``['self']`` - Allows the feature for the same origin as the document
* ``['*']`` - Allows the feature for all origins
* ``['src']`` - Allows the feature for the same origin as the src attribute (iframe context)
* ``['https://example.com']`` - Allows the feature for specific origins (URLs must be quoted)

An origin starts with ``http://`` or ``https://`` and holds no space, quote or backslash. Any other value
is deprecated: 4.0 refuses it.

Common permissions policies:

.. code-block:: yaml

    # config/packages/nelmio_security.yaml
    nelmio_security:
        permissions_policy:
            enabled: true
            policies:
                # Media permissions
                camera: []
                microphone: []

                # Location and sensors
                geolocation: []
                accelerometer: []
                gyroscope: []
                magnetometer: []

                # Payment and authentication
                payment: ['self']
                publickey_credentials_get: ['self']

                # Display and interaction
                fullscreen: ['self']
                picture_in_picture: ['self']
                autoplay: []

Available directive names (automatically converted from ``snake_case`` to ``kebab-case``):

=============================  ======================
Directive                      Default allowlist
=============================  ======================
accelerometer                  self
ambient_light_sensor           self
attribution_reporting          \* (deprecated)
autoplay                       self
bluetooth                      self
browsing_topics                \* (deprecated)
camera                         self
captured_surface_control       self
compute_pressure               self
cross_origin_isolated          self
deferred_fetch                 self
deferred_fetch_minimal         \*
display_capture                self
encrypted_media                self
fullscreen                     self
gamepad                        self
geolocation                    self
gyroscope                      self
hid                            self
identity_credentials_get       self
idle_detection                 self
interest_cohort                none (deprecated)
language_detector              self
local_fonts                    self
magnetometer                   self
microphone                     self
midi                           self
otp_credentials                self
payment                        self
picture_in_picture             \*
publickey_credentials_create   self
publickey_credentials_get      self
screen_wake_lock               self
serial                         self
speaker_selection              self
storage_access                 \*
summarizer                     self
translator                     self
usb                            self
web_share                      self
window_management              self
xr_spatial_tracking            self
=============================  ======================

.. caution::

    Some directive names are experimental and may not be supported by all browsers.
    Using unsupported directives will generate console warnings in browsers like Chrome.

.. caution::

    The ``interest_cohort`` directive is deprecated since 3.10 and will be removed in 4.0. It controlled
    FLoC, an experiment Chrome ended in 2021, and browsers now report it as an unrecognized feature.
    Remove it from your configuration, whatever its value.

.. caution::

    The ``browsing_topics`` and ``attribution_reporting`` directives are deprecated since 3.10 and will
    be removed in 4.0. They control the Topics and Attribution Reporting APIs, which Google retired with
    the other Privacy Sandbox APIs: Chrome is removing them, and the other browsers never implemented
    them. Remove them from your configuration, whatever their value.

Changing the header of a response
---------------------------------

.. versionadded:: 3.10

    The ``#[PermissionsPolicy]`` attribute and the ``setPermission()`` method of the ``SecurityHeaders``
    service were introduced in 3.10.

A video call page needs the camera and the microphone that the rest of your site disables. Allow them on
that page with an attribute on its controller, a class or a method:

.. code-block:: php

    use Nelmio\SecurityBundle\Attribute\PermissionsPolicy;

    #[PermissionsPolicy(['camera' => ['self'], 'microphone' => ['self']])]
    public function call(): Response
    {
        // ...
    }

Or with the ``Nelmio\SecurityBundle\SecurityHeaders`` service, when the allowlist depends on the request:

.. code-block:: php

    $securityHeaders->setPermission('camera', ['self', $room->getProviderOrigin()]);

Each change replaces the allowlist of one feature, and the other features keep their configured
allowlist. A feature is written as in the header (``display-capture``) or as in the configuration
(``display_capture``). An allowlist holds ``*``, ``self``, ``src`` or origins, or is empty to disable the
feature; ``default``, ``null``, the deprecated features and the values 4.0 refuses are refused. The last
change of a feature wins: the attribute of the method replaces that of the class.

.. note::

    Symfony reads the attributes of controllers from 6.2 on. On Symfony 5.4 to 6.1, a controller carrying
    the attribute throws a ``LogicException``: call the service instead. PHP 7.4 reads attributes as
    comments, and ignores them.

The change is not applied when ``permissions_policy`` is not enabled, or when the response already carries
a ``Permissions-Policy`` header. With ``permissions_policy`` enabled and no ``policies``, the header lists
the features changed for the response. The :doc:`profiler </web-profiler>` lists the changes made for each
response, and why one was not applied.

.. _`permissions policy`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy
