# Protokoll

Version 1. Alle Zahlen sind Big Endian. Die Kryptografie stammt vollständig aus
[PyNaCl](https://pynacl.readthedocs.io/) (libsodium).

## Identität

Jeder Node hat ein Ed25519-Schlüsselpaar. Seine **Node ID ist der Public Key** als 64 Hex-Zeichen in
Kleinschreibung. Zum Verschlüsseln wird daraus der passende X25519-Schlüssel abgeleitet, ein zweites
Schlüsselpaar ist nicht nötig.

## Discovery

UDP-Multicast an `239.255.77.80:45454`, TTL 1, alle 5 Sekunden:

```
[Public Key: 32][Signatur: 64][JSON]
```

```json
{"port": 10000, "topics": ["sensor_data"], "timestamp": 1798290000000000000}
```

Signiert wird `py-vault-pubsub/announce/1` gefolgt vom JSON. Der Empfänger verwirft Ankündigungen mit
falscher Signatur, mit mehr als 120 Sekunden Zeitabweichung und solche, die nicht neuer sind als die
letzte. Die IP-Adresse stammt aus dem UDP-Paket und ist nicht signiert.

## Nachrichten zwischen Nodes

Über TCP, je Nachricht:

```
[Länge: 4][SealedBox]
```

Eine Box ist höchstens 1 MiB groß. Ihr Inhalt:

```
[Signatur: 64][Version: 1][Typ: 1][Absender: 32][Empfänger: 32][Sequenz: 8][Inhalt]
```

Signiert wird `py-vault-pubsub/message/1` gefolgt von allem ab der Version.

| Typ | Name | Inhalt | Erlaubt für |
|---|---|---|---|
| 1 | `TOPIC_MESSAGE` | `[Topic-Länge in Bytes: 2][Topic, UTF-8][Daten]` | vertraute Peers |
| 2 | `SUBSCRIBE` | JSON-Liste aller gewünschten Topics | vertraute Peers |
| 3 | `PEER_REQUEST` | leer | alle, höchstens 100 offene Anfragen |

Der Empfänger prüft der Reihe nach: Box, Version, Signatur, Typ, Empfänger, Berechtigung, Zeitfenster und
Sequenz. Scheitert eine Prüfung, trennt er die Verbindung.

### Warum Signatur und SealedBox?

Eine [SealedBox](https://pynacl.readthedocs.io/en/latest/public/#nacl-public-sealedbox) erzeugt für jede
Nachricht ein neues Schlüsselpaar. Nur der Empfänger kann sie öffnen, erfährt aber nicht, von wem sie
stammt. Den Nachweis liefert die Signatur darin. Sie umfasst auch den Empfänger, damit er die Nachricht
nicht neu verpackt an Dritte weiterreichen kann.

Session Keys oder ein Handshake sind nicht nötig. Der Preis sind 190 Byte je Nachricht (mit Länge) und auf
einem aktuellen Rechner etwa 0,1 ms Rechenzeit je Seite.

### Schutz vor Wiederholung

Die Sequenz ist die Uhrzeit in Nanosekunden und steigt beim Absender mit jeder Nachricht. Der Empfänger
merkt sich je Absender die letzte und nimmt nur höhere an. Diese Liste liegt im Speicher. Deshalb gilt
zusätzlich das Zeitfenster von 120 Sekunden.

## Lokale UDP-Schnittstelle

Sie lauscht nur auf `127.0.0.1`, Standardport 9000, und hat keine Anmeldung: Jeder Prozess auf dem Rechner
darf sie nutzen.

| Anfrage | Antwort |
|---|---|
| `{"cmd": "publish", "topic": "t", "payload": "text"}` | `{"status": "ok", "cmd": "publish"}` |
| `{"cmd": "subscribe", "topic": "t"}` | `{"status": "ok", "cmd": "subscribe", "expires_in": 60}` |
| `{"cmd": "unsubscribe", "topic": "t"}` | `{"status": "ok", "cmd": "unsubscribe"}` |
| `{"cmd": "list_topics"}` | `{"status": "ok", "topics": {"t": ["<node_id>"]}}` |
| ungültig oder nicht möglich | `{"status": "error", "msg": "..."}` |

### Nachrichten empfangen

Nach `subscribe` schickt der Node jede Nachricht des Topics an die Adresse, von der der Befehl kam:

```json
{"event": "message", "topic": "t", "source": "<node_id>", "payload": "25.5"}
```

- Ist der Inhalt kein gültiges UTF-8, steht er stattdessen als Base64 in `payload_base64`.
- Passt die Nachricht nicht in ein UDP-Paket (rund 64 KB als JSON), kommen statt des Inhalts `error` und
  `size`.
- Nur Nachrichten haben das Feld `event`. Sie können auch vor der Antwort auf `subscribe` eintreffen.
- Das Abo läuft nach `expires_in` Sekunden ab. Programme erneuern es mit einem weiteren `subscribe`.

Einschränkungen:

- Topics lassen sich hier nicht anbieten.
- Der Node selbst behält sein Abo, auch wenn kein Programm mehr zuhört.
- UDP garantiert keine Zustellung. Liest ein Programm zu langsam, gehen Nachrichten verloren.
