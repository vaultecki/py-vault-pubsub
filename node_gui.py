import asyncio
import logging
import queue
import threading
import tkinter as tk
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime
from tkinter import font, messagebox, ttk
from typing import Any

from node import PubSubNode

EVENT_POLL_MS = 100
REFRESH_MS = 1000


@dataclass
class Started:
    """Node läuft"""


@dataclass
class Failed:
    """Node konnte nicht starten oder ist abgestürzt"""

    error: str


Event = Started | Failed


@dataclass
class Snapshot:
    """Kopie des Node-Zustands, die die GUI gefahrlos lesen darf"""

    node_id: str
    provided: list[str]
    subscribed: list[tuple[str, str]]  # Topic, Provider Node ID
    pending: list[str]
    peers: list[tuple[str, str]]  # Node ID, Status
    requests: list[str]


class NodeThread(threading.Thread):
    """Führt den Node in einem eigenen Event-Loop aus.

    tkinter darf nur aus dem Hauptthread benutzt werden. Dieser Thread meldet sich
    deshalb ausschließlich über die Queue `events`.
    """

    def __init__(self, port: int, local_port: int, config_path: str):
        super().__init__(daemon=True)
        self.port = port
        self.local_port = local_port
        self.config_path = config_path
        self.events: queue.Queue[Event] = queue.Queue()
        self.loop = asyncio.new_event_loop()
        self.node: PubSubNode | None = None

    def run(self) -> None:
        """Node im Thread ausführen"""
        asyncio.set_event_loop(self.loop)
        try:
            self.node = PubSubNode(
                port=self.port, local_port=self.local_port, config_path=self.config_path
            )
            self.loop.run_until_complete(self.node.start())
            self.events.put(Started())
            self.loop.run_forever()
        except Exception as e:
            self.events.put(Failed(str(e)))
        finally:
            if self.node:
                self.loop.run_until_complete(self.node.stop())
            self.loop.close()

    def submit[T](self, coro: Coroutine[Any, Any, T]) -> Future[T]:
        """Coroutine im Event-Loop des Nodes ausführen"""
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        """Node stoppen und auf das Ende des Threads warten"""
        if self.is_alive():
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.join(5)


async def take_snapshot(node: PubSubNode) -> Snapshot:
    """Zustand im Event-Loop des Nodes kopieren"""
    known = node.discovery_service.known_nodes
    peers = [(node_id, "Anfrage offen") for node_id in node.peer_requests]
    for node_id in node.config.peers:
        peers.append((node_id, "Vertraut" if node_id in known else "Vertraut (offline)"))
    listed = {node_id for node_id, _status in peers}
    peers.extend((node_id, "Entdeckt") for node_id in known if node_id not in listed)

    subscribed: list[tuple[str, str]] = []
    pending: list[str] = []
    for topic in sorted(node.subscribed_topics):
        providers = node.get_providers(topic)
        subscribed.extend((topic, provider) for provider in providers)
        if not providers:
            pending.append(topic)
    return Snapshot(
        node_id=node.node_id,
        provided=sorted(node.provided_topics),
        subscribed=subscribed,
        pending=pending,
        peers=peers,
        requests=list(node.peer_requests),
    )


async def request_peer(node: PubSubNode, node_id: str) -> None:
    if not await node.request_peer(node_id):
        raise ConnectionError("Peer gespeichert, aber die Anfrage kam nicht an")


async def reject_peer(node: PubSubNode, node_id: str) -> None:
    node.reject_peer(node_id)


async def remove_peer(node: PubSubNode, node_id: str) -> None:
    node.remove_peer(node_id)


def set_text(widget: tk.Text, content: str) -> None:
    """Inhalt eines schreibgeschützten Textfelds ersetzen"""
    if widget.get("1.0", "end-1c") == content:
        return  # Auswahl und Scrollposition behalten
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", content)
    widget.configure(state="disabled")


def set_rows(tree: ttk.Treeview, rows: list[tuple[str, ...]]) -> None:
    """Zeilen einer Tabelle ersetzen, sofern sie sich geändert haben"""
    old = [tuple(str(v) for v in tree.item(item, "values")) for item in tree.get_children()]
    if old == rows:
        return
    selected = [tree.set(item, 0) for item in tree.selection()]
    tree.delete(*tree.get_children())
    for row in rows:
        item = tree.insert("", "end", values=row, tags=(row[-1],))
        if row[0] in selected:
            tree.selection_add(item)


class NodeGUI:
    """Hauptfenster für Node GUI"""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.thread: NodeThread | None = None
        self.running = False
        self.requests: list[str] = []
        self._snapshot: Future[Snapshot] | None = None

        root.title("py-vault-pubsub")
        root.protocol("WM_DELETE_WINDOW", self.close)

        self._setup_style()
        self._build_controls()
        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self._build_info_tab()
        self._build_peers_tab()
        self._build_topics_tab()
        self._build_logs_tab()
        self._update_controls()

        # Erst jetzt steht fest, wie viel Platz die Bedienelemente brauchen
        root.update_idletasks()
        root.minsize(root.winfo_reqwidth(), root.winfo_reqheight())

        self._poll_events()
        self._refresh()

    # --- Aufbau ---

    def _setup_style(self) -> None:
        """Maße aus der Schrift ableiten, damit die GUI auf HiDPI-Displays passt"""
        default = font.nametofont("TkDefaultFont", root=self.root)
        self.char_width = default.measure("0")
        style = ttk.Style(self.root)
        if self.root.tk.call("tk", "windowingsystem") == "x11":
            style.theme_use("clam")
        style.configure("Treeview", rowheight=int(default.metrics("linespace") * 1.4))
        style.configure("TNotebook.Tab", padding=(self.char_width, self.char_width // 2))

    def _build_controls(self) -> None:
        bar = ttk.Frame(self.root, padding=8)
        bar.pack(fill="x")
        self.port_var = tk.StringVar(self.root, "10000")
        self.local_port_var = tk.StringVar(self.root, "9000")
        self.config_var = tk.StringVar(self.root, "config.json")

        ttk.Label(bar, text="Port:").pack(side="left")
        port = ttk.Spinbox(bar, from_=1024, to=65535, width=7, textvariable=self.port_var)
        port.pack(side="left", padx=(4, 12))
        ttk.Label(bar, text="Lokaler Port:").pack(side="left")
        local = ttk.Spinbox(bar, from_=1024, to=65535, width=7, textvariable=self.local_port_var)
        local.pack(side="left", padx=(4, 12))
        ttk.Label(bar, text="Config:").pack(side="left")
        config = ttk.Entry(bar, textvariable=self.config_var)
        config.pack(side="left", fill="x", expand=True, padx=(4, 12))
        self.settings: list[ttk.Entry] = [port, local, config]

        self.start_btn = ttk.Button(bar, text="Node starten", command=self.start_node)
        self.start_btn.pack(side="left", padx=(0, 4))
        self.stop_btn = ttk.Button(bar, text="Node stoppen", command=self.stop_node)
        self.stop_btn.pack(side="left")

    def _tab(self, title: str) -> ttk.Frame:
        frame = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(frame, text=title)
        return frame

    @staticmethod
    def _scrolled[W: (tk.Text, ttk.Treeview)](frame: ttk.Frame, widget: W) -> W:
        bar = ttk.Scrollbar(frame, command=widget.yview)
        widget.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        widget.pack(side="left", fill="both", expand=True)
        return widget

    def _text(self, parent: ttk.Frame, height: int = 10) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        return self._scrolled(frame, tk.Text(frame, height=height, wrap="word", state="disabled"))

    def _table(self, parent: ttk.Frame, columns: dict[str, int], height: int = 10) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(
            frame, columns=list(columns), show="headings", height=height, selectmode="browse"
        )
        for name, width in columns.items():
            tree.heading(name, text=name, anchor="w")
            tree.column(name, width=width * self.char_width)
        return self._scrolled(frame, tree)

    def _build_info_tab(self) -> None:
        self.info_text = self._text(self._tab("Node Info"))

    def _build_peers_tab(self) -> None:
        self.peers_tab = self._tab("Peers")
        bar = ttk.Frame(self.peers_tab)
        bar.pack(fill="x", pady=(0, 8))
        self.trust_btn = ttk.Button(bar, text="Vertrauen", command=self.trust_peer)
        self.reject_btn = ttk.Button(bar, text="Anfrage ablehnen", command=self.reject_peer)
        self.remove_btn = ttk.Button(bar, text="Vertrauen entziehen", command=self.remove_peer)
        for button in (self.trust_btn, self.reject_btn, self.remove_btn):
            button.pack(side="left", padx=(0, 4))
        ttk.Label(bar, text="Node ID vorher mit dem Besitzer vergleichen.").pack(
            side="left", padx=8
        )
        self.peers_tree = self._table(self.peers_tab, {"Node ID": 66, "Status": 18})
        self.peers_tree.tag_configure("Anfrage offen", foreground="#A85A00")
        self.peers_tree.tag_configure("Vertraut", foreground="#1B7A3D")
        self.peers_tree.bind("<<TreeviewSelect>>", lambda _event: self._update_controls())

    def _build_topics_tab(self) -> None:
        tab = self._tab("Topics")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        self.topic_var = tk.StringVar(self.root)
        ttk.Label(bar, text="Topic:").pack(side="left")
        ttk.Entry(bar, textvariable=self.topic_var).pack(
            side="left", fill="x", expand=True, padx=(4, 12)
        )
        self.provide_btn = ttk.Button(bar, text="Anbieten", command=self.provide_topic)
        self.provide_btn.pack(side="left", padx=(0, 4))
        self.subscribe_btn = ttk.Button(bar, text="Abonnieren", command=self.subscribe_topic)
        self.subscribe_btn.pack(side="left")
        self.topics_tree = self._table(tab, {"Topic": 24, "Anbieter": 24, "Status": 14})
        self.topics_tree.tag_configure("Angeboten", foreground="#1B7A3D")
        self.topics_tree.tag_configure("Abonniert", foreground="#1F5FA8")

    def _build_logs_tab(self) -> None:
        self.logs_text = self._text(self._tab("Logs"))

    # --- Zustand ---

    def _update_controls(self) -> None:
        """Bedienelemente an den Zustand des Nodes anpassen"""

        def state(enabled: bool) -> str:
            return "normal" if enabled else "disabled"

        for entry in self.settings:
            entry.configure(state=state(self.thread is None))
        self.start_btn.configure(state=state(self.thread is None))
        for button in (self.stop_btn, self.provide_btn, self.subscribe_btn):
            button.configure(state=state(self.running))
        status = self._selected_peer()[1] if self.running else ""
        self.trust_btn.configure(state=state(status in ("Anfrage offen", "Entdeckt", "Vertraut")))
        self.reject_btn.configure(state=state(status == "Anfrage offen"))
        self.remove_btn.configure(state=state(status.startswith("Vertraut")))

    def _poll_events(self) -> None:
        """Ereignisse des Node-Threads im Hauptthread verarbeiten"""
        while self.thread is not None:
            try:
                event = self.thread.events.get_nowait()
            except queue.Empty:
                break
            self._handle_event(event)
        self.root.after(EVENT_POLL_MS, self._poll_events)

    def _handle_event(self, event: Event) -> None:
        match event:
            case Started():
                self.running = True
                self.log("Node gestartet")
                self._update_controls()
            case Failed(error):
                self._reset()
                self.log(f"FEHLER: {error}")
                messagebox.showerror("Fehler", f"Node-Fehler: {error}", parent=self.root)

    def _refresh(self) -> None:
        """Anzeige aktualisieren, ohne auf den Node zu warten"""
        if self._snapshot is not None and self._snapshot.done():
            if not self._snapshot.cancelled() and (error := self._snapshot.exception()):
                self.log(f"Fehler beim Aktualisieren: {error}")
            elif not self._snapshot.cancelled():
                self._show(self._snapshot.result())
            self._snapshot = None
        if self.running and self._snapshot is None and self.thread and self.thread.node:
            self._snapshot = self.thread.submit(take_snapshot(self.thread.node))
        self.root.after(REFRESH_MS, self._refresh)

    def _show(self, data: Snapshot) -> None:
        set_text(
            self.info_text,
            f"Status: aktiv\n\nNode ID (zugleich Public Key):\n{data.node_id}\n\n"
            f"Angebotene Topics: {len(data.provided)}\n"
            f"Abonnierte Topics: {len({topic for topic, _provider in data.subscribed})}\n"
            f"Gesuchte Topics: {len(data.pending)}",
        )
        set_rows(self.peers_tree, [*data.peers])
        self._update_controls()
        for node_id in data.requests:
            if node_id not in self.requests:
                self.log(f"Neue Peer-Anfrage: {node_id}")
                self.tabs.select(self.peers_tab)
        self.requests = data.requests
        set_rows(
            self.topics_tree,
            [
                *((topic, "dieser Node", "Angeboten") for topic in data.provided),
                *(
                    (topic, provider[:16] + "...", "Abonniert")
                    for topic, provider in data.subscribed
                ),
                *((topic, "", "Gesucht") for topic in data.pending),
            ],
        )

    # --- Aktionen ---

    def start_node(self) -> None:
        """Node starten"""
        try:
            port, local_port = int(self.port_var.get()), int(self.local_port_var.get())
        except ValueError:
            port = local_port = 0
        config_path = self.config_var.get().strip()
        if not (1024 <= port <= 65535 and 1024 <= local_port <= 65535 and config_path):
            messagebox.showwarning(
                "Warnung", "Ports von 1024 bis 65535 und eine Config angeben.", parent=self.root
            )
            return
        self.log(f"Starte Node auf Port {port}...")
        self.thread = NodeThread(port, local_port, config_path)
        self.thread.start()
        self._update_controls()

    def stop_node(self) -> None:
        """Node stoppen"""
        if self.thread:
            self.thread.stop()
            self._reset()
            self.log("Node gestoppt")

    def _reset(self) -> None:
        self.thread = None
        self.running = False
        self._snapshot = None
        self.requests = []
        set_text(self.info_text, "Node nicht aktiv")
        set_rows(self.peers_tree, [])
        set_rows(self.topics_tree, [])
        self._update_controls()

    def _submit(self, coro: Coroutine[Any, Any, None], success: str) -> None:
        """Aktion im Node ausführen und das Ergebnis protokollieren"""
        if self.thread is None or not self.running:
            coro.close()
            return
        self._await_result(self.thread.submit(coro), success)

    def _await_result(self, future: Future[None], success: str) -> None:
        if not future.done():
            if self.running:
                self.root.after(EVENT_POLL_MS, self._await_result, future, success)
        elif not future.cancelled():
            error = future.exception()
            self.log(f"FEHLER: {error}" if error else success)

    def provide_topic(self) -> None:
        """Topic anbieten"""
        topic = self.topic_var.get().strip()
        if topic and self.thread and self.thread.node:
            self._submit(self.thread.node.provide_topic(topic), f"Topic angeboten: {topic}")
            self.topic_var.set("")

    def subscribe_topic(self) -> None:
        """Topic abonnieren"""
        topic = self.topic_var.get().strip()
        if topic and self.thread and self.thread.node:
            self._submit(self.thread.node.subscribe(topic), f"Topic abonniert: {topic}")
            self.topic_var.set("")

    def _selected_peer(self) -> tuple[str, str]:
        """Node ID und Status der ausgewählten Zeile, sonst leere Texte"""
        selection = self.peers_tree.selection()
        if not selection:
            return "", ""
        return self.peers_tree.set(selection[0], 0), self.peers_tree.set(selection[0], 1)

    def trust_peer(self) -> None:
        """Node vertrauen und ihm eine Anfrage schicken"""
        node_id, _status = self._selected_peer()
        if node_id and self.thread and self.thread.node:
            self._submit(request_peer(self.thread.node, node_id), f"Peer vertraut: {node_id}")

    def reject_peer(self) -> None:
        """Anfrage ablehnen"""
        node_id, _status = self._selected_peer()
        if node_id and self.thread and self.thread.node:
            self._submit(reject_peer(self.thread.node, node_id), f"Anfrage abgelehnt: {node_id}")

    def remove_peer(self) -> None:
        """Vertrauen nach Rückfrage entziehen"""
        node_id, _status = self._selected_peer()
        if not (node_id and self.thread and self.thread.node):
            return
        if messagebox.askyesno("Peer entfernen", f"{node_id}\n\nentfernen?", parent=self.root):
            self._submit(remove_peer(self.thread.node, node_id), f"Peer entfernt: {node_id}")

    def log(self, message: str) -> None:
        """Log-Meldung"""
        self.logs_text.configure(state="normal")
        self.logs_text.insert("end", f"[{datetime.now():%H:%M:%S}] {message}\n")
        self.logs_text.configure(state="disabled")
        self.logs_text.see("end")

    def close(self) -> None:
        """Node beenden und Fenster schließen"""
        if self.thread:
            self.thread.stop()
        self.root.destroy()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    root = tk.Tk()
    NodeGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
