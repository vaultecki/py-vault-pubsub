from pathlib import Path

import pytest

from node import DiscoveryService, PubSubNode


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dateien landen in tmp_path, und nichts geht ins lokale Netz."""

    async def no_multicast(self: DiscoveryService) -> None:
        pass

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(DiscoveryService, "start", no_multicast)


@pytest.fixture
async def make_node(tmp_path: Path):
    nodes: list[PubSubNode] = []

    def factory(name: str) -> PubSubNode:
        node = PubSubNode(port=0, local_port=0, config_path=str(tmp_path / f"{name}.json"))
        nodes.append(node)
        return node

    yield factory
    for node in nodes:
        await node.stop()


def discover(*nodes: PubSubNode) -> None:
    """Ankündigungen direkt austauschen statt per Multicast"""
    for sender in nodes:
        packet = sender.discovery_service.build_announcement()
        for receiver in nodes:
            if receiver is not sender:
                receiver.discovery_service.process_announcement(packet, "127.0.0.1")
