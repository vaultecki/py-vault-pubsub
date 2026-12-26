"""GUI-Tests. Sie brauchen ein Display und werden sonst übersprungen."""

import socket
import time
import tkinter as tk

import pytest

import node_gui
from node import ConfigManager, MessageType, PubSubNode


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def gui(monkeypatch):
    monkeypatch.setattr(node_gui, "REFRESH_MS", 50)
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"kein Display: {e}")
    root.withdraw()
    window = node_gui.NodeGUI(root)
    window.port_var.set(str(free_port(socket.SOCK_STREAM)))
    window.local_port_var.set(str(free_port(socket.SOCK_DGRAM)))
    yield window
    window.close()


def wait_for(gui, condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "Zeit abgelaufen: " + gui.logs_text.get("1.0", "end")
        gui.root.update()
        time.sleep(0.01)


def rows(tree):
    return [tree.item(item, "values") for item in tree.get_children()]


def test_topics_and_restart_on_same_ports(gui):
    for topic in ("eins", "zwei"):
        gui.start_node()
        wait_for(gui, lambda: gui.running)
        gui.topic_var.set(topic)
        gui.provide_topic()
        wait_for(gui, lambda: rows(gui.topics_tree))
        assert rows(gui.topics_tree)[0][0] == topic
        gui.stop_node()
        assert rows(gui.topics_tree) == []


@pytest.mark.parametrize("accept", [True, False])
def test_peer_request_is_decided_in_gui(gui, accept):
    gui.start_node()
    wait_for(gui, lambda: gui.running)
    node = gui.thread.node
    other = PubSubNode(config_path="other.json")
    request = other.crypto.seal(node.node_id, MessageType.PEER_REQUEST, b"")
    gui.thread.submit(node.process_message(request)).result(2)
    wait_for(gui, lambda: rows(gui.peers_tree))
    assert rows(gui.peers_tree) == [(other.node_id, "Anfrage offen")]

    gui.peers_tree.selection_set(gui.peers_tree.get_children()[0])
    wait_for(gui, lambda: str(gui.reject_btn["state"]) == "normal")
    (gui.trust_btn if accept else gui.reject_btn).invoke()
    expected = [(other.node_id, "Vertraut (offline)")] if accept else []
    wait_for(gui, lambda: rows(gui.peers_tree) == expected)
    assert (other.node_id in ConfigManager("config.json").peers) is accept


def test_trust_can_be_withdrawn(gui, monkeypatch):
    monkeypatch.setattr(node_gui.messagebox, "askyesno", lambda *a, **k: True)
    other = ConfigManager("other.json").node_id
    ConfigManager("config.json").add_peer(other)
    gui.start_node()
    wait_for(gui, lambda: rows(gui.peers_tree))
    gui.peers_tree.selection_set(gui.peers_tree.get_children()[0])
    wait_for(gui, lambda: str(gui.remove_btn["state"]) == "normal")
    gui.remove_btn.invoke()
    wait_for(gui, lambda: rows(gui.peers_tree) == [])
    assert ConfigManager("config.json").peers == {}


def test_start_failure_is_reported(gui, monkeypatch, tmp_path):
    errors = []
    monkeypatch.setattr(node_gui.messagebox, "showerror", lambda *a, **k: errors.append(a))
    (tmp_path / "config.json").write_text("kein json")
    gui.start_node()
    wait_for(gui, lambda: errors)
    assert gui.thread is None
    assert str(gui.start_btn["state"]) == "normal"
