"""Verhalten des Nodes, teils mit echten TCP-Verbindungen über localhost."""

import asyncio
import json
import socket
import stat
import time

import pytest
from conftest import discover

import node as node_module
from node import ConfigManager


async def wait_for(condition):
    async with asyncio.timeout(3):
        while not condition():
            await asyncio.sleep(0.01)


async def connected_pair(make_node, topic):
    """Zwei laufende Nodes, die sich vertrauen; b abonniert topic bei a"""
    a, b = make_node("a"), make_node("b")
    received = []

    async def callback(name, payload):
        received.append((name, payload))

    await a.start()
    await b.start()
    a.accept_peer(b.node_id)
    b.accept_peer(a.node_id)
    await a.provide_topic(topic)
    await b.subscribe(topic, callback)
    discover(a, b)
    await wait_for(lambda: b.node_id in a.subscribers.get(topic, {}))
    return a, b, received


async def test_messages_arrive_in_order(make_node):
    a, _b, received = await connected_pair(make_node, "kühlraum")
    payloads = [b"", b"4 Grad", bytes(range(256)) * 500]
    for payload in payloads:
        assert await a.publish("kühlraum", payload)
    await wait_for(lambda: len(received) == len(payloads))
    assert received == [("kühlraum", payload) for payload in payloads]


async def test_only_subscribers_receive(make_node, monkeypatch):
    a, b, received = await connected_pair(make_node, "temp")
    c = make_node("c")
    await c.start()
    a.accept_peer(c.node_id)
    c.accept_peer(a.node_id)
    discover(a, c)
    sent = []
    original = a._send

    async def record(node_id, msg_type, payload):
        sent.append(node_id)
        return await original(node_id, msg_type, payload)

    monkeypatch.setattr(a, "_send", record)
    await a.publish("temp", b"1")
    await wait_for(lambda: received)
    assert sent == [b.node_id]


async def test_peer_request_flow(make_node):
    a, b = make_node("a"), make_node("b")
    await a.start()
    await b.start()
    discover(a, b)
    assert await a.request_peer(b.node_id)
    await wait_for(lambda: b.peer_requests)
    assert b.peer_requests == [a.node_id]
    assert a.node_id not in b.config.peers  # Anfragen allein schafft kein Vertrauen
    b.accept_peer(a.node_id)
    assert b.peer_requests == []
    assert a.node_id in b.config.peers


async def test_removed_peer_gets_nothing(make_node):
    a, b, received = await connected_pair(make_node, "temp")
    a.remove_peer(b.node_id)
    await a.publish("temp", b"1")
    await b.refresh_subscriptions()
    await asyncio.sleep(0.1)
    assert received == []
    assert b.node_id not in a.subscribers["temp"]


async def test_provider_restart_recovers(make_node):
    a, b, received = await connected_pair(make_node, "temp")
    await a.stop()
    a2 = make_node("a")
    await a2.start()
    await a2.provide_topic("temp")
    discover(a2, b)
    await b.refresh_subscriptions()
    await wait_for(lambda: "temp" in a2.subscribers)
    await a2.publish("temp", b"wieder da")
    await wait_for(lambda: received)
    assert received == [("temp", b"wieder da")]


async def test_failing_callback_does_not_block_others(make_node):
    node = make_node("a")
    received = []

    async def broken(topic, payload):
        raise RuntimeError("kaputt")

    async def ok(topic, payload):
        received.append(payload)

    await node.provide_topic("temp")
    await node.subscribe("temp", broken)
    await node.subscribe("temp", ok)
    await node.publish("temp", b"22")
    assert received == [b"22"]


async def test_message_log_has_no_payload(make_node):
    node = make_node("a")
    await node.provide_topic("temp")
    await node.publish("temp", b"streng-geheim")
    content = node.message_logger.log_file.read_text()
    assert json.loads(content)["payload_size"] == len(b"streng-geheim")
    assert "streng-geheim" not in content


async def test_expired_nodes_are_forgotten(make_node, monkeypatch):
    a, b = make_node("a"), make_node("b")
    a.port = b.port = 1
    discover(a, b)
    a.discovery_service.remove_expired()
    assert b.node_id in a.discovery_service.known_nodes
    monkeypatch.setattr(node_module, "NODE_TIMEOUT", -1)
    a.discovery_service.remove_expired()
    assert a.discovery_service.known_nodes == {}


async def test_occupied_port_fails_and_restart_works(make_node):
    a, b = make_node("a"), make_node("b")
    await a.start()
    b.port = a.port
    with pytest.raises(OSError):
        await b.start()
    await a.stop()
    await b.start()


async def test_local_udp_interface(make_node):
    node = make_node("a")
    await node.start()
    await node.provide_topic("temp")
    assert node.local_interface.sock is not None
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        client.connect(node.local_interface.sock.getsockname())

        async def call(data):
            await loop.sock_sendall(client, data)
            return json.loads(await asyncio.wait_for(loop.sock_recv(client, 4096), 2))

        assert (await call(b'{"cmd": "list_topics"}'))["topics"] == {"temp": [node.node_id]}
        publish = b'{"cmd": "publish", "topic": "%s", "payload": "1"}'
        assert (await call(publish % b"temp"))["status"] == "ok"
        assert (await call(publish % b"fremd"))["status"] == "error"
        assert (await call(b'{"cmd": "subscribe", "topic": "x"}'))["status"] == "ok"
        for invalid in (
            b"kein json",
            b"[]",
            b'{"cmd": "publish"}',
            b'{"cmd": "subscribe", "topic": 1}',
            b'{"cmd": "?"}',
        ):
            assert (await call(invalid))["status"] == "error"


class UdpClient:
    """Externes Programm an der lokalen Schnittstelle"""

    def __init__(self, sock):
        self.socket = sock

    async def receive(self):
        loop = asyncio.get_running_loop()
        return json.loads(await asyncio.wait_for(loop.sock_recv(self.socket, 65536), 2))

    async def call(self, node, **message):
        address = node.local_interface.sock.getsockname()
        self.socket.sendto(json.dumps(message).encode(), address)
        return await self.receive()


@pytest.fixture
def udp_client():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        yield UdpClient(sock)


async def test_external_program_receives_messages(make_node, udp_client):
    a, b, _received = await connected_pair(make_node, "temp")
    answer = await udp_client.call(b, cmd="subscribe", topic="temp")
    assert answer == {"status": "ok", "cmd": "subscribe", "expires_in": 60}
    message = {"event": "message", "topic": "temp", "source": a.node_id}

    await a.publish("temp", "4 °C".encode())
    assert await udp_client.receive() == message | {"payload": "4 °C"}
    await a.publish("temp", b"\xff\x00")
    assert await udp_client.receive() == message | {"payload_base64": "/wA="}
    await a.publish("temp", b"x" * 70000)
    too_big = await udp_client.receive()
    assert too_big["size"] == 70000
    assert "payload" not in too_big


async def test_external_program_can_unsubscribe(make_node, udp_client):
    a, b, received = await connected_pair(make_node, "temp")
    await udp_client.call(b, cmd="subscribe", topic="temp")
    await udp_client.call(b, cmd="unsubscribe", topic="temp")
    await a.publish("temp", b"1")
    await wait_for(lambda: received)
    with pytest.raises(BlockingIOError):
        udp_client.socket.recv(1)


async def test_external_subscription_expires(make_node, udp_client, monkeypatch):
    node = make_node("a")
    await node.start()
    await node.provide_topic("temp")
    monkeypatch.setattr(node_module, "LOCAL_SUBSCRIPTION_TIMEOUT", 0)
    await udp_client.call(node, cmd="subscribe", topic="temp")
    await node.publish("temp", b"1")
    assert node.local_interface.clients == {}
    with pytest.raises(BlockingIOError):
        udp_client.socket.recv(1)


def test_config_is_private_and_stable(tmp_path):
    path = tmp_path / "a.json"
    first = ConfigManager(str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert ConfigManager(str(path)).node_id == first.node_id


def test_old_config_with_keys_is_not_overwritten(tmp_path):
    path = tmp_path / "alt.json"
    old = json.dumps({"node_id": "uuid", "private_key": "-----BEGIN", "peers": {}})
    path.write_text(old)
    with pytest.raises(ValueError, match="altes Format"):
        ConfigManager(str(path))
    assert path.read_text() == old


def test_old_config_without_keys_is_upgraded(tmp_path):
    path = tmp_path / "leer.json"
    path.write_text(json.dumps({"node_id": "uuid", "private_key": None, "peers": {}}))
    assert len(ConfigManager(str(path)).node_id) == 64


async def test_stale_subscription_is_ignored(make_node, monkeypatch):
    node = make_node("a")
    sent = []

    async def record(*args):
        sent.append(args)

    monkeypatch.setattr(node, "_send", record)
    await node.provide_topic("temp")
    old = time.monotonic() - node_module.SUBSCRIPTION_TIMEOUT - 1
    node.subscribers["temp"] = {"weg": old}
    await node.publish("temp", b"1")
    assert sent == []
