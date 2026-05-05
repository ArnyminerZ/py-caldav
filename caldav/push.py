#!/usr/bin/env python
"""
WebDAV-Push client support (draft-bitfire-webdav-push-00).

This module provides:
- Dataclasses for parsed push information and subscription results.
- ``parse_push_info()``  — extract push properties from a PROPFIND result.
- ``parse_push_message()`` — parse an incoming push-message XML body.
- ``build_push_register_xml()`` — build the POST body for subscription registration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from lxml import etree

from caldav.elements import dav
from caldav.elements.push import (
    WEBDAV_PUSH_NS,
    AuthSecret,
    ContentEncoding,
    ContentUpdate,
    Expires,
    PropertyUpdate,
    PushRegister,
    PushResource,
    Subscription,
    SubscriptionPublicKey,
    Topic,
    Trigger,
    VapidPublicKey,
    WebPush,
    WebPushSubscription,
    _push_ns,
    _push_nsmap,
)


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class WebPushTransport:
    """Information about the Web Push transport advertised by the server."""

    vapid_public_key: str | None = None
    vapid_key_type: str = "p256ecdsa"


@dataclass
class PushTransportsInfo:
    """Transports advertised by the server via the ``<P:transports>`` property."""

    web_push: WebPushTransport | None = None


@dataclass
class PushSupportedTriggers:
    """Supported triggers advertised by the server.

    ``content_update_depth`` and ``property_update_depth`` are either
    ``"0"``, ``"1"``, ``"infinity"``, or ``None`` if that trigger is not
    supported.
    """

    content_update_depth: str | None = None
    property_update_depth: str | None = None


@dataclass
class PushInfo:
    """All WebDAV-Push information retrieved via PROPFIND."""

    transports: PushTransportsInfo | None = None
    topic: str | None = None
    supported_triggers: PushSupportedTriggers | None = None


@dataclass
class PushSubscriptionResult:
    """Result of a successful push subscription registration (POST push-register)."""

    registration_url: str
    expires: str


@dataclass
class PushMessageResult:
    """Parsed incoming push-message XML body.

    ``topic`` is ``None`` for VAPID key-rotation messages (spec §6.2.1).
    """

    topic: str | None = None
    has_content_update: bool = False
    content_update_sync_token: str | None = None
    has_property_update: bool = False
    property_update_props: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _find_depth(parent_elem: Any) -> str | None:
    """Return the text of a ``<DAV:depth>`` child, or ``None``."""
    depth_elem = parent_elem.find(dav.Depth.tag)
    if depth_elem is not None and depth_elem.text:
        return depth_elem.text.strip()
    return None


def parse_push_info(props: dict[str, Any]) -> PushInfo:
    """Extract ``PushInfo`` from the properties dict of a PROPFIND result.

    ``props`` is the ``properties`` attribute of a ``PropfindResult`` — a flat
    dict mapping Clark-notation tag strings to either plain text or lxml
    ``_Element`` objects (as produced by ``_element_to_value`` / ``_extract_properties``).

    Returns a ``PushInfo`` instance; all fields default to ``None`` if the
    corresponding property was not found.
    """
    info = PushInfo()

    # --- topic ---
    topic_tag = _push_ns("topic")
    if topic_tag in props:
        value = props[topic_tag]
        if isinstance(value, str):
            info.topic = value
        elif hasattr(value, "text") and value.text:
            info.topic = value.text.strip()

    # --- transports ---
    transports_tag = _push_ns("transports")
    if transports_tag in props:
        transports_elem = props[transports_tag]
        if hasattr(transports_elem, "find"):
            web_push_elem = transports_elem.find(_push_ns("web-push"))
            if web_push_elem is not None:
                vapid_elem = web_push_elem.find(_push_ns("vapid-public-key"))
                if vapid_elem is not None:
                    info.transports = PushTransportsInfo(
                        web_push=WebPushTransport(
                            vapid_public_key=vapid_elem.text.strip() if vapid_elem.text else None,
                            vapid_key_type=vapid_elem.get("type", "p256ecdsa"),
                        )
                    )
                else:
                    info.transports = PushTransportsInfo(web_push=WebPushTransport())
        # Support a simple string value (e.g. just "web-push" for minimal servers)
        elif isinstance(transports_elem, str) and "web-push" in transports_elem:
            info.transports = PushTransportsInfo(web_push=WebPushTransport())

    # --- supported-triggers ---
    triggers_tag = _push_ns("supported-triggers")
    if triggers_tag in props:
        triggers_elem = props[triggers_tag]
        if hasattr(triggers_elem, "find"):
            st = PushSupportedTriggers()
            cu_elem = triggers_elem.find(_push_ns("content-update"))
            if cu_elem is not None:
                st.content_update_depth = _find_depth(cu_elem)
            pu_elem = triggers_elem.find(_push_ns("property-update"))
            if pu_elem is not None:
                st.property_update_depth = _find_depth(pu_elem)
            info.supported_triggers = st

    return info


def parse_push_message(xml_bytes: bytes) -> PushMessageResult:
    """Parse an incoming ``<P:push-message>`` XML body.

    Returns a ``PushMessageResult`` describing what changed.  Handles the
    VAPID key-rotation message (no ``<P:topic>`` element) as per §6.2.1.
    """
    tree = etree.fromstring(xml_bytes)

    # Handle both cases: root IS <push-message>, or is a wrapper around it.
    push_message_tag = _push_ns("push-message")
    if tree.tag != push_message_tag:
        pm = tree.find(".//" + push_message_tag)
        if pm is None:
            raise ValueError("No <push-message> element found in XML")
    else:
        pm = tree

    result = PushMessageResult()

    # topic
    topic_elem = pm.find(_push_ns("topic"))
    if topic_elem is not None and topic_elem.text:
        result.topic = topic_elem.text.strip()

    # content-update
    cu_elem = pm.find(_push_ns("content-update"))
    if cu_elem is not None:
        result.has_content_update = True
        sync_token_elem = cu_elem.find(dav.SyncToken.tag)
        if sync_token_elem is not None and sync_token_elem.text:
            result.content_update_sync_token = sync_token_elem.text.strip()

    # property-update
    pu_elem = pm.find(_push_ns("property-update"))
    if pu_elem is not None:
        result.has_property_update = True
        prop_elem = pu_elem.find(dav.Prop.tag)
        if prop_elem is not None:
            result.property_update_props = [child.tag for child in prop_elem]

    return result


# ---------------------------------------------------------------------------
# Request body builder
# ---------------------------------------------------------------------------


def build_push_register_xml(
    push_resource: str,
    content_encoding: str = "aes128gcm",
    subscription_public_key: str | None = None,
    subscription_public_key_type: str = "p256dh",
    auth_secret: str | None = None,
    content_update_depth: str | None = "1",
    property_update_depth: str | None = None,
    property_update_props: list[str] | None = None,
    expires: str | None = None,
) -> str:
    """Build the ``<P:push-register>`` POST body XML string.

    At least one of ``content_update_depth`` or ``property_update_depth`` must
    be provided (the server will return 403 no-trigger-supported otherwise).

    Args:
        push_resource: Absolute URI of the push endpoint (Web Push push resource).
        content_encoding: Content encoding for encrypted messages (currently only
            ``"aes128gcm"`` is defined).
        subscription_public_key: Base64url-encoded public key of the client's
            key pair (for message encryption, RFC 8291).  Required when using
            message encryption with the Web Push transport.
        subscription_public_key_type: Key type attribute value (default ``"p256dh"``).
        auth_secret: Base64url-encoded authentication secret (RFC 8291).
        content_update_depth: Depth for content-update trigger (``"0"``, ``"1"``,
            ``"infinity"``, or ``None`` to omit).
        property_update_depth: Depth for property-update trigger (``"0"``, ``"1"``,
            ``"infinity"``, or ``None`` to omit).
        property_update_props: Optional list of Clark-notation property tag strings
            the client is interested in for property updates (e.g.
            ``["{DAV:}displayname", "{DAV:}owner"]``).
        expires: Requested expiration in IMF-fixdate format, or ``None``.

    Returns:
        UTF-8 XML string ready to POST with ``Content-Type: application/xml``.
    """
    if not push_resource:
        raise ValueError("push_resource must be provided")
    if content_update_depth is None and property_update_depth is None:
        raise ValueError("At least one of content_update_depth or property_update_depth must be set")

    # Build web-push-subscription
    wp_sub = WebPushSubscription()
    wp_sub += PushResource(push_resource)
    wp_sub += ContentEncoding(content_encoding)
    if subscription_public_key:
        wp_sub += SubscriptionPublicKey(subscription_public_key, key_type=subscription_public_key_type)
    if auth_secret:
        wp_sub += AuthSecret(auth_secret)

    subscription = Subscription() + wp_sub

    # Build trigger
    trigger = Trigger()
    if content_update_depth is not None:
        cu = ContentUpdate() + dav.Depth(content_update_depth)
        trigger += cu
    if property_update_depth is not None:
        pu = PropertyUpdate() + dav.Depth(property_update_depth)
        if property_update_props:
            prop = dav.Prop()
            for prop_tag in property_update_props:
                # Create a minimal element for each requested property
                prop_elem_wrapper = _RawTagElement(prop_tag)
                prop += prop_elem_wrapper
            pu += prop
        trigger += pu

    # Build push-register root
    register = PushRegister() + subscription + trigger
    if expires:
        register += Expires(expires)

    return etree.tostring(
        register.xmlelement(),
        encoding="unicode",
        xml_declaration=False,
        pretty_print=False,
    )


class _RawTagElement:
    """Minimal helper to wrap a raw Clark-notation tag as a serialisable element."""

    def __init__(self, tag: str) -> None:
        self._tag = tag

    def xmlelement(self):
        return etree.Element(self._tag, nsmap=_push_nsmap)
