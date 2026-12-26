# Architektur

[`node.py`](../node.py) enthält den Node, [`node_gui.py`](../node_gui.py) die tkinter-Oberfläche. Der Node
läuft vollständig in einem asyncio-Event-Loop.

```
externes Programm ──UDP 127.0.0.1──▶ LocalInterface ─┐
                                                      ▼
GUI (eigener Thread) ─────────────────────────▶ PubSubNode ──▶ CryptoManager
                                                 │        │
                                   DiscoveryService      NodeConnection / TCP-Server
                                          │                        │
                                  UDP-Multicast 45454       TCP (Standard 10000)
                                          └──────── andere Nodes ───┘
```

## Komponenten

| Klasse | Aufgabe |
|---|---|
| `PubSubNode` | Verbindet alle Teile, verwaltet Topics, Abos und Peers, nimmt TCP-Verbindungen an |
| `ConfigManager` | Liest und schreibt Schlüssel und Peers |
| `CryptoManager` | Signiert, verschlüsselt und prüft Nachrichten mit PyNaCl |
| `DiscoveryService` | Kündigt den Node an und führt die Liste erreichbarer Nodes |
| `NodeConnection` | Ausgehende TCP-Verbindung, eine je Node |
| `LocalInterface` | UDP-Befehle von Programmen auf demselben Rechner |
| `MessageLogger` | Schreibt Metadaten jeder Nachricht als JSON-Zeile |

## Bekannt oder vertraut

- **`known_nodes`:** Nodes, die sich in den letzten 30 Sekunden gemeldet haben. Nur im Speicher.
- **`peers`:** Nodes, denen dieser Node vertraut. Dauerhaft in der Config.

Zum Senden muss ein Node bekannt sein, denn daher stammt die Adresse. Zum Empfangen muss er vertraut
sein. Vertrauen gilt immer nur für den eigenen Node und wird nicht verteilt.

## Abläufe

**Peer aufnehmen:** `request_peer()` speichert den anderen Node als vertraut und schickt ihm eine Anfrage.
Dort steht sie in `peer_requests`, bis `accept_peer()` oder `reject_peer()` sie erledigt.

**Topic anbieten:** Das Topic steht in jeder Ankündigung, also spätestens nach 5 Sekunden.

**Topic abonnieren:** Der Node abonniert bei allen vertrauten Anbietern. Er erneuert das Abo alle 5
Sekunden und sobald ein Node neue Topics meldet. Beim Anbieter verfällt es nach 30 Sekunden. So heilen
Neustarts auf beiden Seiten von selbst.

**Veröffentlichen:** Die Nachricht geht einzeln verschlüsselt an jeden Node mit gültigem Abo.

## Konfiguration

```json
{
  "node_id": "<Public Key, 64 Hex-Zeichen>",
  "signing_key": "<privater Schlüssel, 64 Hex-Zeichen>",
  "peers": {
    "<node_id des Peers>": {"added": "2026-12-26T14:00:00"}
  }
}
```

`node_id` steht nur zur Information darin und wird aus dem Schlüssel berechnet. Die Datei wird atomar und
mit den Rechten `0600` geschrieben. Configs früherer Versionen mit Schlüsseln oder Peers lehnt der Node
ab, ohne sie zu verändern.

## Nachrichtenprotokoll

Jeder Node legt im Arbeitsverzeichnis `message_logs/messages_JJJJMMTT_HHMMSS.log` an. Eine Zeile enthält
Zeitpunkt, Richtung, Topic, Absender, Größe und SHA-256 des Inhalts, nicht den Inhalt selbst. Kurze oder
erratbare Inhalte verrät der Hash trotzdem.

## GUI

Die GUI startet den Node in einem eigenen Thread mit eigenem Event-Loop (`NodeThread`). tkinter darf nur
aus dem Hauptthread benutzt werden, daher gibt es zwei feste Wege:

- **GUI zum Node:** `NodeThread.submit()` führt Coroutinen im Event-Loop des Nodes aus.
- **Node zur GUI:** Start und Fehler landen in einer Queue. Für die Anzeige holt die GUI jede Sekunde eine
  Kopie des Zustands (`Snapshot`).
