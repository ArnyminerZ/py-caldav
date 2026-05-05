#!/usr/bin/env python
"""
Unit tests for WebDAV-Push support (draft-bitfire-webdav-push-00).

No internet communication is performed; HTTP calls are mocked.
"""
from unittest import mock

import pytest
from lxml import etree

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
    Transports,
    Trigger,
    VapidPublicKey,
    WebPush,
    WebPushSubscription,
    _push_ns,
    _push_nsmap,
)
from caldav.elements import dav
from caldav.lib.error import (
    InvalidPushSubscriptionError,
    NoSupportedTriggerError,
    NotFoundError,
    PushNotAvailableError,
)
from caldav.push import (
    PushInfo,
    PushMessageResult,
    PushSubscriptionResult,
    PushSupportedTriggers,
    PushTransportsInfo,
    WebPushTransport,
    build_push_register_xml,
    parse_push_info,
    parse_push_message,
)


# ---------------------------------------------------------------------------
# XML Element building tests
# ---------------------------------------------------------------------------


class TestPushElements:
    def test_push_register_basic_xml(self):
        """PushRegister element serialises with the P: namespace prefix."""
        wp_sub = WebPushSubscription()
        wp_sub += PushResource("https://push.example.net/sub123")
        wp_sub += ContentEncoding("aes128gcm")
        wp_sub += SubscriptionPublicKey("BCVxsr7N_key", key_type="p256dh")
        wp_sub += AuthSecret("BTBZMqHH6r4auth")

        sub = Subscription() + wp_sub
        trigger = Trigger() + (ContentUpdate() + dav.Depth("1"))
        register = PushRegister() + sub + trigger

        xml_str = str(register)
        assert "push-register" in xml_str
        assert WEBDAV_PUSH_NS in xml_str
        assert "web-push-subscription" in xml_str
        assert "push-resource" in xml_str
        assert "https://push.example.net/sub123" in xml_str
        assert "aes128gcm" in xml_str
        assert "content-update" in xml_str
        assert "BCVxsr7N_key" in xml_str
        assert "BTBZMqHH6r4auth" in xml_str

    def test_push_register_with_both_triggers(self):
        """PushRegister with content-update and property-update triggers."""
        wp_sub = WebPushSubscription()
        wp_sub += PushResource("https://push.example.net/sub456")
        wp_sub += ContentEncoding("aes128gcm")

        sub = Subscription() + wp_sub
        cu = ContentUpdate() + dav.Depth("infinity")
        pu = PropertyUpdate() + dav.Depth("0")
        trigger = Trigger() + cu + pu
        expires = Expires("Wed, 20 Dec 2023 10:03:31 GMT")
        register = PushRegister() + sub + trigger + expires

        xml_str = str(register)
        assert "content-update" in xml_str
        assert "property-update" in xml_str
        assert "infinity" in xml_str
        assert "Wed, 20 Dec 2023 10:03:31 GMT" in xml_str

    def test_vapid_public_key_attribute(self):
        """VapidPublicKey element includes type attribute."""
        key = VapidPublicKey("BA1Hxzyi1RUM1b5w==", key_type="p256ecdsa")
        xml_elem = key.xmlelement()
        assert xml_elem.get("type") == "p256ecdsa"
        assert xml_elem.text == "BA1Hxzyi1RUM1b5w=="

    def test_subscription_public_key_attribute(self):
        """SubscriptionPublicKey element includes type attribute."""
        key = SubscriptionPublicKey("BCVxsr7N==", key_type="p256dh")
        xml_elem = key.xmlelement()
        assert xml_elem.get("type") == "p256dh"
        assert xml_elem.text == "BCVxsr7N=="

    def test_topic_tag(self):
        t = Topic("O7M1nQ7cKkKTKsoS_j6Z3w")
        xml_elem = t.xmlelement()
        assert xml_elem.tag == _push_ns("topic")
        assert xml_elem.text == "O7M1nQ7cKkKTKsoS_j6Z3w"

    def test_push_elements_have_push_namespace(self):
        """All P: elements should be in the WebDAV-Push namespace."""
        for cls in [
            PushRegister, Subscription, Trigger, WebPushSubscription,
            PushResource, ContentEncoding, AuthSecret, ContentUpdate,
            PropertyUpdate, Transports,
        ]:
            elem = cls()
            assert WEBDAV_PUSH_NS in elem.xmlelement().tag


# ---------------------------------------------------------------------------
# build_push_register_xml tests
# ---------------------------------------------------------------------------


class TestBuildPushRegisterXml:
    def test_minimal_content_update(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub1",
        )
        root = etree.fromstring(xml_str.encode())
        assert root.tag == _push_ns("push-register")
        # push-resource present
        pr = root.find(".//" + _push_ns("push-resource"))
        assert pr is not None
        assert pr.text == "https://push.example.net/sub1"
        # content-update trigger present
        cu = root.find(".//" + _push_ns("content-update"))
        assert cu is not None
        depth = cu.find(dav.Depth.tag)
        assert depth is not None
        assert depth.text == "1"  # default

    def test_both_triggers(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub2",
            content_update_depth="infinity",
            property_update_depth="0",
        )
        root = etree.fromstring(xml_str.encode())
        cu = root.find(".//" + _push_ns("content-update"))
        assert cu is not None
        assert cu.find(dav.Depth.tag).text == "infinity"
        pu = root.find(".//" + _push_ns("property-update"))
        assert pu is not None
        assert pu.find(dav.Depth.tag).text == "0"

    def test_property_update_only(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub3",
            content_update_depth=None,
            property_update_depth="0",
        )
        root = etree.fromstring(xml_str.encode())
        assert root.find(".//" + _push_ns("content-update")) is None
        pu = root.find(".//" + _push_ns("property-update"))
        assert pu is not None

    def test_with_encryption_fields(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub4",
            content_encoding="aes128gcm",
            subscription_public_key="BCVxsr7N_key",
            auth_secret="BTBZMqHH6r4auth",
        )
        root = etree.fromstring(xml_str.encode())
        enc = root.find(".//" + _push_ns("content-encoding"))
        assert enc is not None and enc.text == "aes128gcm"
        pk = root.find(".//" + _push_ns("subscription-public-key"))
        assert pk is not None and pk.text == "BCVxsr7N_key"
        assert pk.get("type") == "p256dh"
        auth = root.find(".//" + _push_ns("auth-secret"))
        assert auth is not None and auth.text == "BTBZMqHH6r4auth"

    def test_with_expires(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub5",
            expires="Wed, 20 Dec 2023 10:03:31 GMT",
        )
        root = etree.fromstring(xml_str.encode())
        exp = root.find(".//" + _push_ns("expires"))
        assert exp is not None
        assert "Dec 2023" in exp.text

    def test_with_property_update_props(self):
        xml_str = build_push_register_xml(
            push_resource="https://push.example.net/sub6",
            content_update_depth=None,
            property_update_depth="0",
            property_update_props=["{DAV:}displayname", "{DAV:}owner"],
        )
        root = etree.fromstring(xml_str.encode())
        prop = root.find(".//" + dav.Prop.tag)
        assert prop is not None
        tags = [child.tag for child in prop]
        assert "{DAV:}displayname" in tags
        assert "{DAV:}owner" in tags

    def test_no_push_resource_raises(self):
        with pytest.raises(ValueError):
            build_push_register_xml(push_resource="")

    def test_no_triggers_raises(self):
        with pytest.raises(ValueError):
            build_push_register_xml(
                push_resource="https://push.example.net/sub7",
                content_update_depth=None,
                property_update_depth=None,
            )


# ---------------------------------------------------------------------------
# parse_push_info tests
# ---------------------------------------------------------------------------


# Spec example PROPFIND response (Section 2.1)
_PROPFIND_PUSH_RESPONSE = b"""<?xml version="1.0" encoding="utf-8" ?>
<multistatus xmlns="DAV:" xmlns:P="https://bitfire.at/webdav-push">
  <response>
    <href>/webdav/collection/</href>
    <propstat>
      <prop>
        <P:transports>
          <P:web-push>
            <P:vapid-public-key type="p256ecdsa">BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic</P:vapid-public-key>
          </P:web-push>
        </P:transports>
        <P:topic>O7M1nQ7cKkKTKsoS_j6Z3w</P:topic>
        <P:supported-triggers>
          <P:content-update>
            <depth>1</depth>
          </P:content-update>
          <P:property-update>
            <depth>0</depth>
          </P:property-update>
        </P:supported-triggers>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"""


def _parse_propfind_to_props(xml_bytes: bytes) -> dict:
    """Parse a multistatus PROPFIND response and return the first result's props as raw elements."""
    tree = etree.fromstring(xml_bytes)
    # Find the first propstat/prop
    ns = {"D": "DAV:"}
    prop = tree.find(".//D:propstat/D:prop", ns)
    if prop is None:
        return {}
    return {child.tag: child for child in prop}


class TestParsePushInfo:
    def test_parse_full_info(self):
        props = _parse_propfind_to_props(_PROPFIND_PUSH_RESPONSE)
        info = parse_push_info(props)

        assert info.topic == "O7M1nQ7cKkKTKsoS_j6Z3w"

        assert info.transports is not None
        assert info.transports.web_push is not None
        assert info.transports.web_push.vapid_public_key == "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic"
        assert info.transports.web_push.vapid_key_type == "p256ecdsa"

        assert info.supported_triggers is not None
        assert info.supported_triggers.content_update_depth == "1"
        assert info.supported_triggers.property_update_depth == "0"

    def test_parse_empty_props(self):
        info = parse_push_info({})
        assert info.topic is None
        assert info.transports is None
        assert info.supported_triggers is None

    def test_parse_web_push_without_vapid(self):
        xml = b"""<?xml version="1.0" encoding="utf-8" ?>
<prop xmlns="DAV:" xmlns:P="https://bitfire.at/webdav-push">
  <P:transports><P:web-push/></P:transports>
  <P:topic>abc123</P:topic>
  <P:supported-triggers>
    <P:content-update><depth>1</depth></P:content-update>
  </P:supported-triggers>
</prop>"""
        tree = etree.fromstring(xml)
        props = {child.tag: child for child in tree}
        info = parse_push_info(props)
        assert info.topic == "abc123"
        assert info.transports is not None
        assert info.transports.web_push is not None
        assert info.transports.web_push.vapid_public_key is None
        assert info.supported_triggers.property_update_depth is None


# ---------------------------------------------------------------------------
# parse_push_message tests
# ---------------------------------------------------------------------------


# Spec example push message (Section 4.1)
_PUSH_MESSAGE_BOTH = b"""<?xml version="1.0" encoding="utf-8" ?>
<push-message xmlns="https://bitfire.at/webdav-push" xmlns:D="DAV:">
  <topic>O7M1nQ7cKkKTKsoS_j6Z3w</topic>
  <content-update>
    <D:sync-token>http://example.com/sync/10</D:sync-token>
  </content-update>
  <property-update />
</push-message>"""

_PUSH_MESSAGE_CONTENT_ONLY = b"""<?xml version="1.0" encoding="utf-8" ?>
<push-message xmlns="https://bitfire.at/webdav-push" xmlns:D="DAV:">
  <topic>some-topic-id</topic>
  <content-update>
    <D:sync-token>http://example.com/sync/42</D:sync-token>
  </content-update>
</push-message>"""

_PUSH_MESSAGE_PROPERTY_ONLY = b"""<?xml version="1.0" encoding="utf-8" ?>
<push-message xmlns="https://bitfire.at/webdav-push" xmlns:D="DAV:">
  <topic>some-topic-id</topic>
  <property-update />
</push-message>"""

# VAPID key rotation message (Section 6.2.1) — no <topic>
_PUSH_MESSAGE_KEY_ROTATION = b"""<?xml version="1.0" encoding="utf-8" ?>
<push-message xmlns="https://bitfire.at/webdav-push" xmlns:D="DAV:">
  <property-update>
    <D:prop>
      <transports />
    </D:prop>
  </property-update>
</push-message>"""


class TestParsePushMessage:
    def test_parse_both_updates(self):
        result = parse_push_message(_PUSH_MESSAGE_BOTH)
        assert result.topic == "O7M1nQ7cKkKTKsoS_j6Z3w"
        assert result.has_content_update is True
        assert result.content_update_sync_token == "http://example.com/sync/10"
        assert result.has_property_update is True
        assert result.property_update_props == []

    def test_parse_content_update_only(self):
        result = parse_push_message(_PUSH_MESSAGE_CONTENT_ONLY)
        assert result.topic == "some-topic-id"
        assert result.has_content_update is True
        assert result.content_update_sync_token == "http://example.com/sync/42"
        assert result.has_property_update is False

    def test_parse_property_update_only(self):
        result = parse_push_message(_PUSH_MESSAGE_PROPERTY_ONLY)
        assert result.topic == "some-topic-id"
        assert result.has_content_update is False
        assert result.has_property_update is True
        assert result.property_update_props == []

    def test_parse_vapid_key_rotation(self):
        """VAPID key rotation messages have no topic."""
        result = parse_push_message(_PUSH_MESSAGE_KEY_ROTATION)
        assert result.topic is None
        assert result.has_property_update is True
        assert result.has_content_update is False

    def test_parse_property_update_with_props(self):
        xml = b"""<?xml version="1.0" encoding="utf-8" ?>
<push-message xmlns="https://bitfire.at/webdav-push" xmlns:D="DAV:">
  <topic>xyz</topic>
  <property-update>
    <D:prop>
      <D:displayname/>
      <D:owner/>
    </D:prop>
  </property-update>
</push-message>"""
        result = parse_push_message(xml)
        assert result.has_property_update is True
        assert "{DAV:}displayname" in result.property_update_props
        assert "{DAV:}owner" in result.property_update_props

    def test_parse_invalid_xml_raises(self):
        with pytest.raises(Exception):
            parse_push_message(b"not xml at all")

    def test_parse_missing_push_message_element_raises(self):
        with pytest.raises(ValueError):
            parse_push_message(b"<root><other/></root>")


# ---------------------------------------------------------------------------
# Calendar.subscribe_push / unsubscribe_push tests (mocked HTTP)
# ---------------------------------------------------------------------------


def _make_mock_response(status: int, headers: dict | None = None, raw: str = ""):
    """Create a minimal mock DAVResponse-like object."""
    response = mock.MagicMock()
    response.status = status
    response.headers = headers or {}
    response._raw = raw
    response.reason = raw
    return response


def _make_calendar():
    """Create a Calendar object with a mocked sync DAVClient."""
    from caldav.collection import Calendar
    from caldav.davclient import DAVClient

    client = mock.MagicMock(spec=DAVClient)
    # Make is_async_client return False (sync mode)
    client.__class__ = DAVClient

    cal = Calendar.__new__(Calendar)
    cal.client = client
    cal.url = mock.MagicMock()
    cal.url.__str__ = mock.Mock(return_value="https://caldav.example.com/calendars/user/cal/")
    cal.id = None
    cal.parent = None
    cal.props = {}
    return cal


class TestSubscribePush:
    def test_subscribe_push_success_204(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            204,
            headers={
                "Location": "https://caldav.example.com/webdav/subscriptions/io6Efei4ooph",
                "Expires": "Wed, 02 Oct 2024 07:28:00 GMT",
            },
        )

        result = cal.subscribe_push(
            push_resource="https://up.example.net/yohd4yai5Phiz1wi",
        )

        assert isinstance(result, PushSubscriptionResult)
        assert result.registration_url == "https://caldav.example.com/webdav/subscriptions/io6Efei4ooph"
        assert result.expires == "Wed, 02 Oct 2024 07:28:00 GMT"

    def test_subscribe_push_success_201(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            201,
            headers={
                "Location": "https://caldav.example.com/webdav/subscriptions/newreg",
                "Expires": "Mon, 01 Jan 2025 00:00:00 GMT",
            },
        )

        result = cal.subscribe_push(
            push_resource="https://up.example.net/sub",
            content_update_depth="infinity",
        )

        assert isinstance(result, PushSubscriptionResult)
        assert result.registration_url == "https://caldav.example.com/webdav/subscriptions/newreg"

    def test_subscribe_push_sends_correct_content_type(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            204,
            headers={"Location": "https://example.com/reg/1", "Expires": ""},
        )

        cal.subscribe_push(push_resource="https://push.example.net/sub")

        args, kwargs = cal.client.post.call_args
        headers = kwargs.get("headers", args[2] if len(args) > 2 else {})
        assert headers.get("Content-Type") == "application/xml; charset=utf-8"

    def test_subscribe_push_sends_push_dont_notify(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            204,
            headers={"Location": "https://example.com/reg/2", "Expires": ""},
        )

        cal.subscribe_push(
            push_resource="https://push.example.net/sub",
            push_dont_notify="*",
        )

        args, kwargs = cal.client.post.call_args
        headers = kwargs.get("headers", args[2] if len(args) > 2 else {})
        assert headers.get("Push-Dont-Notify") == "*"

    def test_subscribe_push_403_push_not_available(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            403, raw="push-not-available"
        )

        with pytest.raises(PushNotAvailableError):
            cal.subscribe_push(push_resource="https://push.example.net/sub")

    def test_subscribe_push_403_invalid_subscription(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            403, raw="invalid-subscription"
        )

        with pytest.raises(InvalidPushSubscriptionError):
            cal.subscribe_push(push_resource="https://push.example.net/sub")

    def test_subscribe_push_403_no_trigger(self):
        cal = _make_calendar()
        cal.client.post.return_value = _make_mock_response(
            403, raw="no-trigger-supported"
        )

        with pytest.raises(NoSupportedTriggerError):
            cal.subscribe_push(push_resource="https://push.example.net/sub")


class TestUnsubscribePush:
    def test_unsubscribe_success(self):
        cal = _make_calendar()
        cal.client.delete.return_value = _make_mock_response(204)

        # Should not raise
        cal.unsubscribe_push("https://caldav.example.com/webdav/subscriptions/io6Efei4ooph")
        cal.client.delete.assert_called_once_with(
            "https://caldav.example.com/webdav/subscriptions/io6Efei4ooph"
        )

    def test_unsubscribe_not_found(self):
        cal = _make_calendar()
        cal.client.delete.return_value = _make_mock_response(404)

        with pytest.raises(NotFoundError):
            cal.unsubscribe_push("https://caldav.example.com/webdav/subscriptions/gone")


# ---------------------------------------------------------------------------
# DAVClient.supports_webdav_push tests
# ---------------------------------------------------------------------------


class TestSupportsWebdavPush:
    def _make_client(self, dav_header: str):
        from caldav.davclient import DAVClient

        client = mock.MagicMock(spec=DAVClient)
        # make supports_webdav_push use the real implementation
        client.supports_webdav_push = DAVClient.supports_webdav_push.__get__(client, DAVClient)

        mock_response = mock.MagicMock()
        mock_response.headers = {"DAV": dav_header}
        client.options.return_value = mock_response
        client.url = "https://caldav.example.com/"
        return client

    def test_returns_true_when_header_present(self):
        client = self._make_client("1, 2, calendar-access, webdav-push")
        assert client.supports_webdav_push("https://caldav.example.com/calendars/") is True

    def test_returns_false_when_header_absent(self):
        client = self._make_client("1, 2, calendar-access")
        assert client.supports_webdav_push("https://caldav.example.com/calendars/") is False

    def test_returns_false_when_no_dav_header(self):
        from caldav.davclient import DAVClient

        client = mock.MagicMock(spec=DAVClient)
        client.supports_webdav_push = DAVClient.supports_webdav_push.__get__(client, DAVClient)
        mock_response = mock.MagicMock()
        mock_response.headers = {}
        client.options.return_value = mock_response
        client.url = "https://caldav.example.com/"

        assert client.supports_webdav_push("https://caldav.example.com/") is False
