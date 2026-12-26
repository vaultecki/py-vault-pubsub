<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="py-vault-pubsub" width="480">
  </picture>
</p>

Ein dezentrales Publish-Subscribe-Netzwerk für lokale Netze, geschrieben in Python. Nodes finden sich
per UDP-Multicast, bieten Topics an und abonnieren sie. Jede Nachricht ist mit
[PyNaCl](https://pynacl.readthedocs.io/) signiert und verschlüsselt. Eine tkinter-Oberfläche zeigt den
Zustand des Nodes und verwaltet vertrauenswürdige Peers.

> [!NOTE]
> **Experimenteller Stand.** Das Protokoll kann sich noch ändern, und die Kryptografie wurde nicht
> unabhängig geprüft. Die Grenzen stehen in [Bekannte Einschränkungen](doc/bekannte-probleme.md).

## Funktionen

- **Automatische Suche:** Nodes im selben Netz finden sich ohne zentrale Stelle.
- **Prüfbare Identität:** Die Node ID ist der Public Key und lässt sich nicht fälschen.
- **Eigenes Vertrauen:** Jeder Node entscheidet selbst, von wem er Nachrichten annimmt.
- **Verschlüsselte Nachrichten:** Ed25519-Signatur in einer SealedBox, geschützt gegen Wiederholung.
- **Anbindung:** als Python-Bibliothek, über die GUI oder per JSON über lokales UDP.

## Installation

Voraussetzung ist Python 3.12 oder neuer. Die GUI braucht zusätzlich tkinter. Es gehört zu Python, viele
Linux-Distributionen liefern es aber getrennt aus: `python3-tk` (Debian, Ubuntu), `python3-tkinter`
(Fedora) oder `tk` (Arch).

```bash
git clone https://github.com/vaultecki/py-vault-pubsub.git
cd py-vault-pubsub
python3.12 -m venv .venv
source .venv/bin/activate      # fish: source .venv/bin/activate.fish
pip install -e .
```

## Schnellstart

### Mit GUI

```bash
vault-pubsub-gui
```

1. Port, lokalen Port und Config-Datei wählen, dann **Node starten**. Beim ersten Start entsteht das
   Schlüsselpaar.
2. Im Reiter **Peers** erscheinen gefundene Nodes. Node ID mit dem Besitzer vergleichen, den Node
   auswählen und **Vertrauen** klicken.
3. Der andere Node zeigt „Anfrage offen“. Klickt man dort ebenfalls auf **Vertrauen**, können beide
   Nachrichten austauschen.
4. Im Reiter **Topics** Topics anbieten oder abonnieren.

### Als Bibliothek

```python
import asyncio

from node import PubSubNode


async def on_message(topic: str, payload: bytes):
    print(topic, payload)


async def main():
    node = PubSubNode(port=10000, local_port=9000, config_path="config.json")
    await node.start()
    try:
        print("Meine Node ID:", node.node_id)
        node.accept_peer("<Node ID des anderen>")

        await node.provide_topic("sensor_data")
        await node.subscribe("anderes_topic", on_message)
        while True:
            await node.publish("sensor_data", b"25.5")
            await asyncio.sleep(5)
    finally:
        await node.stop()


asyncio.run(main())
```

Beide Nodes müssen sich gegenseitig mit `accept_peer()` aufnehmen.
Mehrere Nodes auf einem Rechner brauchen jeweils eigene Werte für `port`, `local_port` und
`config_path`.

### Aus anderen Programmen

Ein laufender Node nimmt JSON-Befehle per UDP auf `127.0.0.1:9000` entgegen. So empfängt ein beliebiges
Programm Nachrichten:

```python
import json
import socket
import time

NODE = ("127.0.0.1", 9000)
subscribe = json.dumps({"cmd": "subscribe", "topic": "sensor_data"}).encode()

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    renew_at = 0.0
    while True:
        if time.monotonic() >= renew_at:  # Abo läuft nach 60 Sekunden ab
            sock.sendto(subscribe, NODE)
            renew_at = time.monotonic() + 20
        try:
            message = json.loads(sock.recv(65536))
        except TimeoutError:
            continue
        if message.get("event") == "message":
            print(message["topic"], message.get("payload"))
```

Alle Befehle beschreibt die [Protokolldokumentation](doc/protokoll.md#lokale-udp-schnittstelle).

## Umgang mit Schlüsseln

Die Config-Datei enthält den **privaten Schlüssel im Klartext**. Der Node legt sie so an, dass nur der
eigene Benutzer sie lesen kann. Nie weitergeben oder einchecken; `config*.json` und `node_*.json` im
Projektordner stehen deshalb in der `.gitignore`. Wer den Schlüssel kennt, kann sich als dieser Node
ausgeben und auch früher mitgeschnittene Nachrichten an ihn lesen.

## Dokumentation

- [Architektur](doc/architektur.md): Komponenten, Abläufe und Konfiguration
- [Protokoll](doc/protokoll.md): Paketformate, Kryptografie und lokale Schnittstelle
- [Bekannte Einschränkungen](doc/bekannte-probleme.md): was fehlt und was die Verschlüsselung nicht leistet

## Entwicklung

```bash
pip install --upgrade pip      # --group benötigt pip 25.1 oder neuer
pip install -e . --group dev

ruff check .
ruff format --check .
mypy
pytest
```

Die Tests senden nichts ins Netz. GUI-Tests brauchen ein Display und werden sonst übersprungen.

## Fehlersuche

| Symptom | Prüfen |
|---|---|
| `No module named 'tkinter'` | tkinter über die Paketverwaltung installieren, siehe Installation |
| Node findet keine anderen | Gleiches Subnetz? Multicast aktiv? Lässt die Firewall UDP 45454 durch? |
| Node gefunden, aber keine Verbindung | Lässt die Firewall den TCP-Port (Standard 10000) durch? |
| Nachrichten kommen nicht an | Haben beide Nodes einander vertraut? Sonst meldet das Log `nicht erlaubt` |
| `Zeitstempel … weicht zu stark ab` | Uhren abgleichen, erlaubt sind 2 Minuten Unterschied |
| `Address already in use` | Anderen Port wählen oder den zweiten Node beenden |
| `hat ein altes Format` | Config stammt von einer früheren Version: umbenennen und neu starten |

## Lizenz

[Apache License 2.0](LICENSE). Die Lizenzen der verwendeten Pakete stehen in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
