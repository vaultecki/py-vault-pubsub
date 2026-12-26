"""Angriffe, die der Node abweisen muss."""

import asyncio
import json
import time

import pytest
from conftest import discover
from nacl.public import SealedBox

import node as node_module
from node import MAX_FRAME_SIZE, MessageType, ProtocolError, encode_topic_message, parse_node_id


@pytest.fixture
def trio(make_node):
    """a und b vertrauen sich, eve ist fremd"""
    a, b, eve = make_node("a"), make_node("b"), make_node("eve")
    a.accept_peer(b.node_id)
    b.accept_peer(a.node_id)
    return a, b, eve


def allow(_sender, _msg_type):
    return True


async def test_payload_and_sender_are_not_visible(trio):
    a, b, eve = trio
    sealed = a.crypto.seal(b.node_id, MessageType.TOPIC_MESSAGE, b"geheimer Inhalt")
    assert b"geheimer Inhalt" not in sealed
    assert a.crypto.public_key not in sealed
    with pytest.raises(ProtocolError):
        eve.crypto.open(sealed, allow)
    assert b.crypto.open(sealed, allow)[0] == a.node_id


async def test_every_modified_byte_is_detected(trio):
    a, b, _eve = trio
    sealed = a.crypto.seal(b.node_id, MessageType.TOPIC_MESSAGE, b"x")
    for index in range(len(sealed)):
        broken = bytearray(sealed)
        broken[index] ^= 1
        with pytest.raises(ProtocolError):
            b.crypto.open(bytes(broken), allow)


@pytest.mark.parametrize("data", [b"", b"x", b"x" * 48, b"x" * 500])
async def test_garbage_is_rejected(trio, data):
    a, _b, _eve = trio
    with pytest.raises(ProtocolError):
        a.crypto.open(data, allow)
    box = SealedBox(parse_node_id(a.node_id).to_curve25519_public_key())
    with pytest.raises(ProtocolError):
        a.crypto.open(box.encrypt(data), allow)


async def test_replay_is_rejected(trio):
    a, b, _eve = trio
    sealed = a.crypto.seal(b.node_id, MessageType.SUBSCRIBE, b"[]")
    await b.process_message(sealed)
    with pytest.raises(ProtocolError, match="wiederholt"):
        await b.process_message(sealed)


async def test_old_message_is_rejected(trio, monkeypatch):
    a, b, _eve = trio
    sealed = a.crypto.seal(b.node_id, MessageType.SUBSCRIBE, b"[]")
    monkeypatch.setattr(node_module, "MAX_CLOCK_SKEW", -1)
    with pytest.raises(ProtocolError, match="Zeitstempel"):
        await b.process_message(sealed)


async def test_recipient_cannot_forward_message_as_sender(trio):
    """b darf eine Nachricht von a nicht neu verpackt an eve weiterreichen"""
    a, b, eve = trio
    sealed = a.crypto.seal(b.node_id, MessageType.PEER_REQUEST, b"")
    signed = b.crypto._box.decrypt(sealed)
    forwarded = SealedBox(parse_node_id(eve.node_id).to_curve25519_public_key()).encrypt(signed)
    with pytest.raises(ProtocolError, match="anderen Node"):
        eve.crypto.open(forwarded, allow)


@pytest.mark.parametrize("msg_type", [MessageType.TOPIC_MESSAGE, MessageType.SUBSCRIBE])
async def test_strangers_can_only_send_requests(trio, msg_type):
    a, _b, eve = trio
    await a.provide_topic("temp")
    payload = encode_topic_message("temp", b"1") if msg_type == 1 else b'["temp"]'
    with pytest.raises(ProtocolError, match="nicht erlaubt"):
        await a.process_message(eve.crypto.seal(a.node_id, msg_type, payload))
    assert eve.node_id not in a.config.peers
    assert a.subscribers == {}


async def test_peer_requests_are_limited(trio, monkeypatch):
    a, _b, eve = trio
    monkeypatch.setattr(node_module, "MAX_PEER_REQUESTS", 0)
    with pytest.raises(ProtocolError):
        await a.process_message(eve.crypto.seal(a.node_id, MessageType.PEER_REQUEST, b""))
    assert a.peer_requests == []


async def test_announcement_cannot_be_forged_or_replayed(trio):
    a, b, eve = trio
    a.port = b.port = eve.port = 1234
    packet = b.discovery_service.build_announcement()
    forged = b.crypto.public_key + eve.discovery_service.build_announcement()[32:]
    with pytest.raises(ProtocolError):
        a.discovery_service.process_announcement(forged, "10.0.0.66")
    a.discovery_service.process_announcement(packet, "10.0.0.2")
    with pytest.raises(ProtocolError, match="veraltet"):
        a.discovery_service.process_announcement(packet, "10.0.0.66")
    assert a.discovery_service.known_nodes[b.node_id].ip == "10.0.0.2"


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        json.dumps({"port": "1", "topics": [], "timestamp": time.time_ns()}).encode(),
        json.dumps({"port": 1, "topics": [1], "timestamp": time.time_ns()}).encode(),
    ],
)
async def test_malformed_announcements(trio, body):
    a, b, _eve = trio
    signature = b.crypto.signing_key.sign(node_module.ANNOUNCE_CONTEXT + body).signature
    with pytest.raises(ProtocolError):
        a.discovery_service.process_announcement(b.crypto.public_key + signature + body, "::1")


async def test_topics_of_strangers_are_not_subscribed(trio):
    a, _b, eve = trio
    a.port = eve.port = 1234
    await eve.provide_topic("temp")
    discover(a, eve)
    assert a.get_all_topics() == {"temp": [eve.node_id]}
    assert a.get_providers("temp") == []


async def test_server_drops_bad_connections_and_keeps_running(trio):
    a, _b, _eve = trio
    await a.start()
    for data in ((MAX_FRAME_SIZE + 1).to_bytes(4), (5).to_bytes(4) + b"hallo"):
        reader, writer = await asyncio.open_connection("127.0.0.1", a.port)
        writer.write(data)
        assert await asyncio.wait_for(reader.read(), 2) == b""
        writer.close()


@pytest.mark.parametrize("node_id", ["", "zz", "00" * 31, "AB" * 32, "00" * 32])
def test_invalid_node_ids(node_id):
    with pytest.raises(ValueError):
        parse_node_id(node_id)
