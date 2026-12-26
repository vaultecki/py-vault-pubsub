import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import socket
import struct
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from pathlib import Path
from typing import Any

from nacl.exceptions import CryptoError
from nacl.public import SealedBox
from nacl.signing import SigningKey, VerifyKey

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = 1
KEY_SIZE = 32
SIGNATURE_SIZE = 64

DISCOVERY_GROUP = '239.255.77.80'
DISCOVERY_PORT = 45454
ANNOUNCE_INTERVAL = 5
NODE_TIMEOUT = 30

SUBSCRIBE_INTERVAL = 5
SUBSCRIPTION_TIMEOUT = 30

# Externe Programme müssen ihr Abo in dieser Zeit erneuern
LOCAL_SUBSCRIPTION_TIMEOUT = 60
MAX_UDP_PAYLOAD = 65507

# So weit dürfen die Uhren zweier Nodes höchstens auseinanderliegen
MAX_CLOCK_SKEW = 120
MAX_FRAME_SIZE = 1024 * 1024
MAX_PEER_REQUESTS = 100
CONNECT_TIMEOUT = 5

# Trennt die beiden Signaturzwecke, damit keine Signatur im anderen Kontext gilt
MESSAGE_CONTEXT = b'py-vault-pubsub/message/1'
ANNOUNCE_CONTEXT = b'py-vault-pubsub/announce/1'

# Version, Typ, Absender, Empfänger, Sequenznummer (Zeit in ns)
HEADER = struct.Struct('>BB32s32sQ')

MessageCallback = Callable[[str, bytes], Coroutine[Any, Any, None]]


class ProtocolError(Exception):
    """Paket ist ungültig, gefälscht, veraltet oder nicht für uns bestimmt"""


class MessageType(IntEnum):
    TOPIC_MESSAGE = 1
    SUBSCRIBE = 2
    PEER_REQUEST = 3


@dataclass
class KnownNode:
    """Per Discovery gefundener Node. Das sagt nichts über Vertrauen aus."""

    ip: str
    port: int
    topics: list[str]
    timestamp: int  # vom Absender signiert, in ns
    last_seen: float  # eigene monotone Uhr


def parse_node_id(node_id: str) -> VerifyKey:
    """Die Node ID ist der hexkodierte Ed25519-Public-Key"""
    key = bytes.fromhex(node_id)
    if len(key) != KEY_SIZE or key.hex() != node_id:
        raise ValueError(f"Ungültige Node ID: {node_id!r}")
    verify_key = VerifyKey(key)
    try:
        verify_key.to_curve25519_public_key()
    except CryptoError as e:
        raise ValueError(f"Node ID ist kein gültiger Schlüssel: {node_id!r}") from e
    return verify_key


class ConfigManager:
    """Verwaltet die Konfigurationsdatei"""

    def __init__(self, config_path: str = "config.json"):
        self.config_path = Path(config_path)
        self.signing_key: SigningKey
        self.peers: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        """Konfiguration laden oder neu erstellen"""
        data: dict[str, Any] = {}
        if self.config_path.exists():
            data = json.loads(self.config_path.read_text(encoding='utf-8'))

        if data.get('signing_key'):
            self.signing_key = SigningKey(bytes.fromhex(data['signing_key']))
            self.peers = data.get('peers', {})
            for node_id in self.peers:
                parse_node_id(node_id)
        elif data.get('private_key') or data.get('peers'):
            # Nicht überschreiben: Darin stehen Schlüssel oder Peers des alten Formats
            raise ValueError(
                f"{self.config_path} hat ein altes Format. Bitte umbenennen oder löschen."
            )
        else:
            logger.info("Erzeuge neues Schlüsselpaar")
            self.signing_key = SigningKey.generate()
            self.save()

    @property
    def node_id(self) -> str:
        return bytes(self.signing_key.verify_key).hex()

    def save(self) -> None:
        """Atomar speichern, nur für den eigenen Benutzer lesbar"""
        data = {
            'node_id': self.node_id,
            'signing_key': bytes(self.signing_key).hex(),
            'peers': self.peers,
        }
        tmp_path = self.config_path.with_name(self.config_path.name + '.tmp')
        tmp_path.unlink(missing_ok=True)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        tmp_path.replace(self.config_path)

    def add_peer(self, node_id: str) -> None:
        """Node als vertrauenswürdig speichern"""
        parse_node_id(node_id)
        if node_id not in self.peers:
            self.peers[node_id] = {'added': datetime.now().isoformat(timespec='seconds')}
            self.save()
            logger.info(f"Peer hinzugefügt: {node_id}")

    def remove_peer(self, node_id: str) -> None:
        """Vertrauen entziehen"""
        if self.peers.pop(node_id, None) is not None:
            self.save()
            logger.info(f"Peer entfernt: {node_id}")


class CryptoManager:
    """Signiert mit Ed25519 und verschlüsselt mit SealedBox (X25519, XSalsa20-Poly1305).

    Eine SealedBox verrät dem Empfänger nicht, wer sie geschlossen hat. Deshalb liegt
    in jeder Box eine Signatur, die auch Typ, Empfänger und Sequenznummer abdeckt.
    """

    def __init__(self, signing_key: SigningKey):
        self.signing_key = signing_key
        self.public_key = bytes(signing_key.verify_key)
        self._box = SealedBox(signing_key.to_curve25519_private_key())
        self._last_sent = 0
        self._last_received: dict[bytes, int] = {}

    def _next_sequence(self) -> int:
        self._last_sent = max(time.time_ns(), self._last_sent + 1)
        return self._last_sent

    def seal(self, recipient_id: str, msg_type: MessageType, payload: bytes) -> bytes:
        """Nachricht signieren und für den Empfänger verschlüsseln"""
        recipient = parse_node_id(recipient_id)
        message = (
            HEADER.pack(
                PROTOCOL_VERSION,
                msg_type,
                self.public_key,
                bytes(recipient),
                self._next_sequence(),
            )
            + payload
        )
        signature = self.signing_key.sign(MESSAGE_CONTEXT + message).signature
        return SealedBox(recipient.to_curve25519_public_key()).encrypt(signature + message)

    def open(
        self, sealed: bytes, is_allowed: Callable[[str, MessageType], bool]
    ) -> tuple[str, MessageType, bytes]:
        """Nachricht entschlüsseln und vollständig prüfen: (Node ID, Typ, Inhalt)

        Erst nach allen Prüfungen, auch `is_allowed`, wird die Sequenznummer gespeichert.
        Fremde können den Speicher dadurch nicht füllen.
        """
        try:
            plain = self._box.decrypt(sealed)
            signature, message = plain[:SIGNATURE_SIZE], plain[SIGNATURE_SIZE:]
            version, type_id, sender, recipient, sequence = HEADER.unpack_from(message)
            if version != PROTOCOL_VERSION:
                raise ProtocolError(f"Unbekannte Protokollversion {version}")
            VerifyKey(sender).verify(MESSAGE_CONTEXT + message, signature)
            msg_type = MessageType(type_id)
        except (CryptoError, ValueError, TypeError, struct.error) as e:
            raise ProtocolError(f"Ungültige Nachricht: {e}") from e

        if recipient != self.public_key:
            raise ProtocolError("Nachricht ist für einen anderen Node bestimmt")
        sender_id = sender.hex()
        if not is_allowed(sender_id, msg_type):
            raise ProtocolError(f"{msg_type.name} von {sender_id[:8]}... nicht erlaubt")
        if not is_fresh(sequence):
            raise ProtocolError(f"Zeitstempel von {sender_id[:8]}... weicht zu stark ab")
        if sequence <= self._last_received.get(sender, 0):
            raise ProtocolError(f"Nachricht von {sender_id[:8]}... wurde wiederholt")
        self._last_received[sender] = sequence
        return sender_id, msg_type, message[HEADER.size :]


def is_fresh(timestamp_ns: int) -> bool:
    """Prüfen, ob ein Zeitstempel im erlaubten Fenster liegt"""
    return abs(time.time_ns() - timestamp_ns) <= MAX_CLOCK_SKEW * 1_000_000_000


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    """Eine Nachricht mit vorangestellter Länge lesen"""
    size = int.from_bytes(await reader.readexactly(4))
    if size > MAX_FRAME_SIZE:
        raise ProtocolError(f"Nachricht zu groß: {size} Bytes")
    return await reader.readexactly(size)


def encode_topic_message(topic: str, payload: bytes) -> bytes:
    name = topic.encode('utf-8')
    return struct.pack('>H', len(name)) + name + payload


def decode_topic_message(data: bytes) -> tuple[str, bytes]:
    (size,) = struct.unpack_from('>H', data)
    if len(data) < 2 + size:
        raise ValueError("Topic abgeschnitten")
    return data[2 : 2 + size].decode('utf-8'), data[2 + size :]


class MessageLogger:
    """Protokolliert Metadaten aller Nachrichten"""

    def __init__(self, log_dir: str = "message_logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        self.log_file = self.log_dir / f"messages_{datetime.now():%Y%m%d_%H%M%S}.log"

    def log_message(self, direction: str, topic: str, source_node_id: str, payload: bytes) -> None:
        """Nachricht protokollieren"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'direction': direction,
            'topic': topic,
            'source_node_id': source_node_id,
            'payload_size': len(payload),
            'payload_hash': hashlib.sha256(payload).hexdigest(),
        }
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry) + '\n')
        except OSError as e:
            logger.error(f"Fehler beim Message Logging: {e}")


def encode_local_message(topic: str, payload: bytes, source_id: str) -> bytes:
    """Nachricht für externe Programme als JSON, Binärdaten als Base64"""
    message: dict[str, Any] = {'event': 'message', 'topic': topic, 'source': source_id}
    try:
        content = {'payload': payload.decode('utf-8')}
    except UnicodeDecodeError:
        content = {'payload_base64': base64.b64encode(payload).decode('ascii')}
    data = json.dumps(message | content).encode('utf-8')
    if len(data) > MAX_UDP_PAYLOAD:
        error = {'error': 'Nachricht zu groß für UDP', 'size': len(payload)}
        data = json.dumps(message | error).encode('utf-8')
    return data


class LocalInterface:
    """Lokale Schnittstelle für externe Programme (UDP)"""

    def __init__(self, node: 'PubSubNode', port: int = 9000):
        self.node = node
        self.port = port
        self.sock: socket.socket | None = None
        # Topic -> Adresse des Programms -> Ablaufzeit
        self.clients: dict[str, dict[tuple[str, int], float]] = {}

    def start(self) -> None:
        """UDP Server starten"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', self.port))
        self.sock.setblocking(False)
        self.node.spawn(self._listen(self.sock))
        logger.info(f"Lokale Schnittstelle auf UDP {self.port} gestartet")

    def close(self) -> None:
        if self.sock:
            self.sock.close()

    async def _listen(self, sock: socket.socket) -> None:
        """Auf eingehende Befehle lauschen"""
        loop = asyncio.get_running_loop()
        while True:
            try:
                data, addr = await loop.sock_recvfrom(sock, 65536)
                response = await self._process_command(data, addr)
                await loop.sock_sendto(sock, json.dumps(response).encode('utf-8'), addr)
            except OSError as e:
                logger.error(f"Fehler bei Schnittstelle: {e}")
                await asyncio.sleep(0.1)

    async def forward(self, topic: str, payload: bytes, source_id: str) -> None:
        """Nachricht an alle Programme mit gültigem Abo weiterleiten"""
        now = time.monotonic()
        clients = {a: t for a, t in self.clients.get(topic, {}).items() if t > now}
        if not clients:
            self.clients.pop(topic, None)
            return
        self.clients[topic] = clients
        if self.sock is None:
            return
        data = encode_local_message(topic, payload, source_id)
        for addr in list(clients):
            try:
                await asyncio.get_running_loop().sock_sendto(self.sock, data, addr)
            except OSError as e:
                logger.warning(f"Weiterleiten an {addr} fehlgeschlagen: {e}")

    async def _process_command(self, data: bytes, addr: tuple[str, int]) -> dict[str, Any]:
        """Befehl von externem Programm verarbeiten"""
        try:
            msg = json.loads(data)
            cmd = msg['cmd']
            if cmd == 'list_topics':
                return {'status': 'ok', 'topics': self.node.get_all_topics()}
            if cmd == 'publish':
                if not await self.node.publish(msg['topic'], msg['payload'].encode('utf-8')):
                    return {'status': 'error', 'msg': 'Topic wird nicht angeboten'}
                return {'status': 'ok', 'cmd': cmd}
            if cmd == 'subscribe':
                topic = msg['topic']
                if not isinstance(topic, str):
                    raise TypeError("topic muss Text sein")
                expires = time.monotonic() + LOCAL_SUBSCRIPTION_TIMEOUT
                self.clients.setdefault(topic, {})[addr] = expires
                await self.node.subscribe(topic)
                return {'status': 'ok', 'cmd': cmd, 'expires_in': LOCAL_SUBSCRIPTION_TIMEOUT}
            if cmd == 'unsubscribe':
                self.clients.get(msg['topic'], {}).pop(addr, None)
                return {'status': 'ok', 'cmd': cmd}
            return {'status': 'error', 'msg': 'Unbekannter Befehl'}
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            return {'status': 'error', 'msg': f'Ungültige Anfrage: {e!r}'}


class DiscoveryService:
    """Findet andere Nodes im lokalen Netz per UDP-Multicast"""

    def __init__(self, node: 'PubSubNode'):
        self.node = node
        self.sock: socket.socket | None = None
        self.known_nodes: dict[str, KnownNode] = {}

    async def start(self) -> None:
        """Discovery Service starten"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('', DISCOVERY_PORT))
        self.sock.setblocking(False)
        try:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            membership = socket.inet_aton(DISCOVERY_GROUP) + socket.inet_aton('0.0.0.0')
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        except OSError as e:
            logger.warning(f"Multicast nicht verfügbar, andere Nodes werden nicht gefunden: {e}")

        self.node.spawn(self._listen(self.sock))
        self.node.spawn(self._announce_loop(self.sock))

    def close(self) -> None:
        if self.sock:
            self.sock.close()

    def build_announcement(self) -> bytes:
        """Signierte Ankündigung: [Public Key][Signatur][JSON]"""
        body = json.dumps(
            {
                'port': self.node.port,
                'topics': sorted(self.node.provided_topics),
                'timestamp': time.time_ns(),
            }
        ).encode('utf-8')
        crypto = self.node.crypto
        signature = crypto.signing_key.sign(ANNOUNCE_CONTEXT + body).signature
        return crypto.public_key + signature + body

    async def _announce_loop(self, sock: socket.socket) -> None:
        """Eigenen Node periodisch ankündigen und verschwundene Nodes vergessen"""
        while True:
            try:
                sock.sendto(self.build_announcement(), (DISCOVERY_GROUP, DISCOVERY_PORT))
            except OSError as e:
                logger.warning(f"Ankündigung fehlgeschlagen: {e}")
            self.remove_expired()
            await asyncio.sleep(ANNOUNCE_INTERVAL)

    def remove_expired(self) -> None:
        limit = time.monotonic() - NODE_TIMEOUT
        for node_id in [n for n, info in self.known_nodes.items() if info.last_seen < limit]:
            del self.known_nodes[node_id]
            logger.info(f"Node nicht mehr erreichbar: {node_id[:8]}...")

    async def _listen(self, sock: socket.socket) -> None:
        """Auf Node Ankündigungen lauschen"""
        loop = asyncio.get_running_loop()
        while True:
            try:
                data, addr = await loop.sock_recvfrom(sock, 65536)
                self.process_announcement(data, addr[0])
            except ProtocolError as e:
                logger.debug(f"Ankündigung verworfen: {e}")
            except OSError as e:
                logger.error(f"Discovery Fehler: {e}")
                await asyncio.sleep(0.1)

    def process_announcement(self, data: bytes, ip: str) -> None:
        """Ankündigung prüfen und Node merken"""
        public_key = data[:KEY_SIZE]
        signature = data[KEY_SIZE : KEY_SIZE + SIGNATURE_SIZE]
        body = data[KEY_SIZE + SIGNATURE_SIZE :]
        if public_key == self.node.crypto.public_key:
            return
        try:
            VerifyKey(public_key).verify(ANNOUNCE_CONTEXT + body, signature)
            msg = json.loads(body)
            port, topics, timestamp = msg['port'], msg['topics'], msg['timestamp']
            if not (
                isinstance(port, int)
                and 0 < port < 65536
                and isinstance(timestamp, int)
                and isinstance(topics, list)
                and all(isinstance(topic, str) for topic in topics)
            ):
                raise ValueError("falsche Feldtypen")
        except (CryptoError, ValueError, TypeError, KeyError) as e:
            raise ProtocolError(f"Ungültige Ankündigung: {e}") from e

        node_id = public_key.hex()
        known = self.known_nodes.get(node_id)
        if not is_fresh(timestamp) or (known and timestamp <= known.timestamp):
            raise ProtocolError("Ankündigung ist veraltet")
        self.known_nodes[node_id] = KnownNode(ip, port, topics, timestamp, time.monotonic())
        if known is None:
            logger.info(f"Node entdeckt: {node_id[:8]}... mit {len(topics)} Topics")
        if known is None or known.topics != topics:
            self.node.spawn(self.node.refresh_subscriptions())


class NodeConnection:
    """Ausgehende TCP-Verbindung zu einem anderen Node"""

    def __init__(self, node: 'PubSubNode', peer_id: str):
        self.node = node
        self.peer_id = peer_id
        self.address: tuple[str, int] | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.lock = asyncio.Lock()

    async def send(self, msg_type: MessageType, payload: bytes) -> bool:
        """Nachricht senden, bei Bedarf vorher (neu) verbinden"""
        info = self.node.discovery_service.known_nodes.get(self.peer_id)
        if info is None:
            logger.warning(f"Node {self.peer_id[:8]}... ist nicht erreichbar")
            return False
        async with self.lock:
            try:
                if self.writer is None or self.address != (info.ip, info.port):
                    await self._connect((info.ip, info.port))
                assert self.writer is not None
                # Erst hier versiegeln, damit die Sequenznummern in Sendereihenfolge steigen
                sealed = self.node.crypto.seal(self.peer_id, msg_type, payload)
                if len(sealed) > MAX_FRAME_SIZE:
                    logger.error(f"Nachricht zu groß: {len(sealed)} Bytes")
                    return False
                self.writer.write(len(sealed).to_bytes(4) + sealed)
                await asyncio.wait_for(self.writer.drain(), CONNECT_TIMEOUT)
                return True
            except (OSError, TimeoutError) as e:
                logger.error(f"Fehler beim Senden an {self.peer_id[:8]}...: {e!r}")
                self.close()
                return False

    async def _connect(self, address: tuple[str, int]) -> None:
        self.close()
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*address), CONNECT_TIMEOUT)
        self.address, self.writer = address, writer
        self.node.spawn(self._watch(reader, writer))
        logger.info(f"Verbunden mit Node {self.peer_id[:8]}... auf {address[0]}:{address[1]}")

    async def _watch(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Erkennen, dass die Gegenseite die Verbindung schließt. Sie sendet hier nie Daten."""
        try:
            await reader.read(1)
        except OSError:
            pass
        finally:
            writer.close()
            if self.writer is writer:
                self.writer = None

    def close(self) -> None:
        if self.writer:
            self.writer.close()
            self.writer = None


class PubSubNode:
    """Hauptknoten mit Publish-Subscribe Funktionalität"""

    def __init__(self, port: int = 10000, local_port: int = 9000, config_path: str = "config.json"):
        self.port = port
        self.config = ConfigManager(config_path)
        self.node_id = self.config.node_id
        self.crypto = CryptoManager(self.config.signing_key)
        self.message_logger = MessageLogger()
        self.local_interface = LocalInterface(self, local_port)
        self.discovery_service = DiscoveryService(self)

        self.provided_topics: set[str] = set()
        self.subscribed_topics: set[str] = set()
        self.message_callbacks: dict[str, list[MessageCallback]] = {}
        self.subscribers: dict[str, dict[str, float]] = {}  # Topic -> Node ID -> Zeitpunkt
        self.peer_requests: list[str] = []  # Node IDs, die auf eine Entscheidung warten

        self._connections: dict[str, NodeConnection] = {}
        self._server: asyncio.Server | None = None
        # asyncio hält nur schwache Referenzen auf Tasks, daher hier festhalten
        self._tasks: set[asyncio.Task[Any]] = set()

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> None:
        """Hintergrund-Task starten, der mit dem Node endet"""
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)

    def _task_done(self, task: asyncio.Task[Any]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and (error := task.exception()):
            logger.error("Hintergrund-Task abgebrochen", exc_info=error)

    # --- Lebenszyklus ---

    async def start(self) -> None:
        """Node starten. Wirft OSError, wenn ein Port belegt ist."""
        try:
            self._server = await asyncio.start_server(self._handle_client, '0.0.0.0', self.port)
            self.port = self._server.sockets[0].getsockname()[1]
            self.local_interface.start()
            await self.discovery_service.start()
            self.spawn(self._subscription_loop())
        except BaseException:
            await self.stop()
            raise
        logger.info(f"Node {self.node_id[:8]}... läuft auf TCP-Port {self.port}")

    async def stop(self) -> None:
        """Verbindungen schließen, Tasks beenden und Ports freigeben"""
        if self._server:
            self._server.close()
        for connection in self._connections.values():
            connection.close()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.local_interface.close()
        self.discovery_service.close()

    # --- Peers ---

    async def request_peer(self, node_id: str) -> bool:
        """Node vertrauen und ihn bitten, auch uns zu vertrauen"""
        self.accept_peer(node_id)
        return await self._send(node_id, MessageType.PEER_REQUEST, b'')

    def accept_peer(self, node_id: str) -> None:
        """Node als vertrauenswürdig aufnehmen"""
        if node_id == self.node_id:
            raise ValueError("Ein Node kann nicht sein eigener Peer sein")
        self.config.add_peer(node_id)
        self.reject_peer(node_id)  # Anfrage ist damit erledigt

    def reject_peer(self, node_id: str) -> None:
        """Offene Anfrage verwerfen"""
        if node_id in self.peer_requests:
            self.peer_requests.remove(node_id)

    def remove_peer(self, node_id: str) -> None:
        """Node das Vertrauen entziehen. Gilt nur für diesen Node."""
        self.config.remove_peer(node_id)
        for nodes in self.subscribers.values():
            nodes.pop(node_id, None)
        if connection := self._connections.pop(node_id, None):
            connection.close()

    # --- Topics ---

    async def provide_topic(self, topic: str) -> None:
        """Topic anbieten. Andere Nodes erfahren es mit der nächsten Ankündigung."""
        self.provided_topics.add(topic)

    async def subscribe(self, topic: str, callback: MessageCallback | None = None) -> None:
        """Topic abonnieren, auch wenn es noch niemand anbietet"""
        if callback is not None:
            self.message_callbacks.setdefault(topic, []).append(callback)
        if topic not in self.subscribed_topics:
            self.subscribed_topics.add(topic)
            await self.refresh_subscriptions()

    async def publish(self, topic: str, payload: bytes) -> bool:
        """An alle Abonnenten senden. False, wenn der Node das Topic nicht anbietet."""
        if topic not in self.provided_topics:
            logger.warning(f"Topic {topic} nicht angeboten")
            return False
        self.message_logger.log_message('sent', topic, self.node_id, payload)
        message = encode_topic_message(topic, payload)
        limit = time.monotonic() - SUBSCRIPTION_TIMEOUT
        receivers = [n for n, seen in self.subscribers.get(topic, {}).items() if seen >= limit]
        await asyncio.gather(
            *(self._send(node_id, MessageType.TOPIC_MESSAGE, message) for node_id in receivers)
        )
        if topic in self.subscribed_topics:
            await self._deliver_message(topic, payload, self.node_id)
        return True

    def get_providers(self, topic: str) -> list[str]:
        """Vertrauenswürdige Nodes, die das Topic gerade anbieten"""
        providers = [self.node_id] if topic in self.provided_topics else []
        for node_id, info in self.discovery_service.known_nodes.items():
            if topic in info.topics and node_id in self.config.peers:
                providers.append(node_id)
        return providers

    def get_all_topics(self) -> dict[str, list[str]]:
        """Alle bekannten Topics und die Node IDs ihrer Anbieter, auch nicht vertrauter"""
        topics: dict[str, list[str]] = {topic: [self.node_id] for topic in self.provided_topics}
        for node_id, info in self.discovery_service.known_nodes.items():
            for topic in info.topics:
                topics.setdefault(topic, []).append(node_id)
        return topics

    async def refresh_subscriptions(self) -> None:
        """Abos bei allen vertrauten Anbietern erneuern"""
        wanted: dict[str, list[str]] = {}
        for topic in self.subscribed_topics:
            for node_id in self.get_providers(topic):
                if node_id != self.node_id:
                    wanted.setdefault(node_id, []).append(topic)
        await asyncio.gather(
            *(
                self._send(node_id, MessageType.SUBSCRIBE, json.dumps(topics).encode('utf-8'))
                for node_id, topics in wanted.items()
            )
        )

    async def _subscription_loop(self) -> None:
        while True:
            await asyncio.sleep(SUBSCRIBE_INTERVAL)
            await self.refresh_subscriptions()

    async def _deliver_message(self, topic: str, payload: bytes, source_id: str) -> None:
        """Nachricht an externe Programme und Callbacks weitergeben"""
        await self.local_interface.forward(topic, payload, source_id)
        for callback in self.message_callbacks.get(topic, []):
            try:
                await callback(topic, payload)
            except Exception:  # fremder Code darf den Node nicht stoppen
                logger.exception(f"Fehler in Callback für {topic}")

    # --- Netzwerk ---

    async def _send(self, node_id: str, msg_type: MessageType, payload: bytes) -> bool:
        connection = self._connections.setdefault(node_id, NodeConnection(self, node_id))
        return await connection.send(msg_type, payload)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Eingehende Verbindung. Der erste ungültige Frame beendet sie."""
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        try:
            while True:
                await self.process_message(await read_frame(reader))
        except (asyncio.IncompleteReadError, OSError):
            pass  # Gegenseite hat die Verbindung beendet
        except ProtocolError as e:
            logger.warning(f"Verbindung getrennt: {e}")
        except asyncio.CancelledError:
            pass  # stop() wurde aufgerufen
        finally:
            self._tasks.discard(task)
            writer.close()

    def _is_allowed(self, sender_id: str, msg_type: MessageType) -> bool:
        """Fremde dürfen nur anfragen, ob sie Peer werden können"""
        if sender_id in self.config.peers:
            return True
        return msg_type is MessageType.PEER_REQUEST and (
            sender_id in self.peer_requests or len(self.peer_requests) < MAX_PEER_REQUESTS
        )

    async def process_message(self, sealed: bytes) -> None:
        """Nachricht prüfen und verarbeiten"""
        sender_id, msg_type, payload = self.crypto.open(sealed, self._is_allowed)
        try:
            match msg_type:
                case MessageType.TOPIC_MESSAGE:
                    topic, data = decode_topic_message(payload)
                    if topic in self.subscribed_topics:
                        self.message_logger.log_message('received', topic, sender_id, data)
                        await self._deliver_message(topic, data, sender_id)
                case MessageType.SUBSCRIBE:
                    for topic in json.loads(payload):
                        if topic in self.provided_topics:
                            self.subscribers.setdefault(topic, {})[sender_id] = time.monotonic()
                case MessageType.PEER_REQUEST:
                    if sender_id not in self.config.peers and sender_id not in self.peer_requests:
                        self.peer_requests.append(sender_id)
                        logger.warning(f"Neue Peer-Anfrage: {sender_id}")
        except (ValueError, TypeError, struct.error) as e:
            raise ProtocolError(f"Ungültiger Inhalt von {sender_id[:8]}...: {e}") from e


async def main() -> None:
    """Beispiel: Node starten"""
    logging.basicConfig(
        level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    node = PubSubNode(port=10000, local_port=9000, config_path="config_node1.json")
    await node.start()
    try:
        await node.provide_topic("sensor_data")
        await asyncio.Event().wait()
    finally:
        await node.stop()


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())
