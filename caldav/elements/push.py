#!/usr/bin/env python
"""
XML elements for WebDAV-Push (draft-bitfire-webdav-push-00).

Namespace: https://bitfire.at/webdav-push
"""
from typing import ClassVar

from lxml import etree

from caldav.lib.namespace import nsmap

from .base import BaseElement, ValuedBaseElement

WEBDAV_PUSH_NS = "https://bitfire.at/webdav-push"

## Local namespace map that adds the push prefix without polluting the global nsmap.
_push_nsmap: dict[str, str] = {**nsmap, "P": WEBDAV_PUSH_NS}


def _push_ns(tag: str) -> str:
    """Return a Clark-notation tag in the WebDAV-Push namespace."""
    return "{%s}%s" % (WEBDAV_PUSH_NS, tag)


class PushBaseElement(BaseElement):
    """Base class for WebDAV-Push XML elements.

    Overrides ``xmlelement()`` to include the ``P`` namespace prefix in the
    serialised output so that push elements are correctly prefixed.
    """

    def xmlelement(self):
        if self.tag is None:
            raise ValueError("Unexpected value None for self.tag")
        if self.attributes is None:
            raise ValueError("Unexpected value None for self.attributes")

        root = etree.Element(self.tag, nsmap=_push_nsmap)
        if self.value is not None:
            root.text = self.value
        for k, v in self.attributes.items():
            root.set(k, v)
        self.xmlchildren(root)
        return root


class PushValuedBaseElement(PushBaseElement):
    def __init__(self, value: str | bytes | None = None) -> None:
        super().__init__(value=value)


# ---------------------------------------------------------------------------
# Push properties (used in PROPFIND requests and responses)
# ---------------------------------------------------------------------------


class Transports(PushBaseElement):
    """``<P:transports>`` — advertises available push transports."""

    tag: ClassVar[str] = _push_ns("transports")


class Topic(PushValuedBaseElement):
    """``<P:topic>`` — server-wide unique identifier for the resource."""

    tag: ClassVar[str] = _push_ns("topic")


class SupportedTriggers(PushBaseElement):
    """``<P:supported-triggers>`` — which triggers the resource supports."""

    tag: ClassVar[str] = _push_ns("supported-triggers")


# ---------------------------------------------------------------------------
# Web Push transport elements (nested inside <P:transports>)
# ---------------------------------------------------------------------------


class WebPush(PushBaseElement):
    """``<P:web-push>`` — Web Push transport descriptor."""

    tag: ClassVar[str] = _push_ns("web-push")


class VapidPublicKey(PushValuedBaseElement):
    """``<P:vapid-public-key type="p256ecdsa">`` — VAPID public key."""

    tag: ClassVar[str] = _push_ns("vapid-public-key")

    def __init__(self, value: str | None = None, key_type: str = "p256ecdsa") -> None:
        super().__init__(value=value)
        self.attributes["type"] = key_type


# ---------------------------------------------------------------------------
# Trigger elements (used in both property responses and push-register bodies)
# ---------------------------------------------------------------------------


class ContentUpdate(PushBaseElement):
    """``<P:content-update>`` — trigger/filter for content updates."""

    tag: ClassVar[str] = _push_ns("content-update")


class PropertyUpdate(PushBaseElement):
    """``<P:property-update>`` — trigger/filter for property updates."""

    tag: ClassVar[str] = _push_ns("property-update")


# ---------------------------------------------------------------------------
# Subscription registration body elements
# ---------------------------------------------------------------------------


class PushRegister(PushBaseElement):
    """``<P:push-register>`` — root element of a subscription registration request."""

    tag: ClassVar[str] = _push_ns("push-register")


class Subscription(PushBaseElement):
    """``<P:subscription>`` — wrapper for transport-specific subscription info."""

    tag: ClassVar[str] = _push_ns("subscription")


class Trigger(PushBaseElement):
    """``<P:trigger>`` — specifies which events the client wants to be notified about."""

    tag: ClassVar[str] = _push_ns("trigger")


class Expires(PushValuedBaseElement):
    """``<P:expires>`` — requested subscription expiration in IMF-fixdate format."""

    tag: ClassVar[str] = _push_ns("expires")


# ---------------------------------------------------------------------------
# Web Push subscription details (nested inside <P:subscription>)
# ---------------------------------------------------------------------------


class WebPushSubscription(PushBaseElement):
    """``<P:web-push-subscription>`` — Web Push subscription details."""

    tag: ClassVar[str] = _push_ns("web-push-subscription")


class PushResource(PushValuedBaseElement):
    """``<P:push-resource>`` — absolute URI of the push endpoint."""

    tag: ClassVar[str] = _push_ns("push-resource")


class ContentEncoding(PushValuedBaseElement):
    """``<P:content-encoding>`` — content encoding for encrypted push messages (e.g. ``aes128gcm``)."""

    tag: ClassVar[str] = _push_ns("content-encoding")


class SubscriptionPublicKey(PushValuedBaseElement):
    """``<P:subscription-public-key type="p256dh">`` — public key for message encryption."""

    tag: ClassVar[str] = _push_ns("subscription-public-key")

    def __init__(self, value: str | None = None, key_type: str = "p256dh") -> None:
        super().__init__(value=value)
        self.attributes["type"] = key_type


class AuthSecret(PushValuedBaseElement):
    """``<P:auth-secret>`` — authentication secret for message encryption."""

    tag: ClassVar[str] = _push_ns("auth-secret")


# ---------------------------------------------------------------------------
# Push message element (received from the push service)
# ---------------------------------------------------------------------------


class PushMessage(PushBaseElement):
    """``<P:push-message>`` — root element of an incoming push notification body."""

    tag: ClassVar[str] = _push_ns("push-message")


# ---------------------------------------------------------------------------
# XML error precondition elements (used inside <DAV:error> on 403 responses)
# ---------------------------------------------------------------------------


class InvalidSubscription(PushBaseElement):
    """``<P:invalid-subscription>`` — the subscription in the request is not valid."""

    tag: ClassVar[str] = _push_ns("invalid-subscription")


class PushNotAvailable(PushBaseElement):
    """``<P:push-not-available>`` — WebDAV-Push is not available for this resource."""

    tag: ClassVar[str] = _push_ns("push-not-available")


class NoTriggerSupported(PushBaseElement):
    """``<P:no-trigger-supported>`` — none of the requested triggers are supported."""

    tag: ClassVar[str] = _push_ns("no-trigger-supported")
