# Bekannte Einschränkungen

Stand: 26. Dezember 2026.

## Sicherheit

- **Kein Forward Secrecy für den Empfänger.** Wer den privaten Schlüssel eines Nodes erbeutet, kann auch
  früher mitgeschnittene Nachrichten an ihn lesen. Das ist eine Eigenschaft der SealedBox. Abhilfe wäre ein
  Handshake mit kurzlebigen Schlüsseln auf beiden Seiten.
- **Metadaten sind sichtbar.** Node IDs, Topic-Namen und Adressen stehen offen in den Ankündigungen. Wer mit
  wem wann und wie viel kommuniziert, ist im Netz erkennbar.
- **Wiederholung nach Neustart.** Innerhalb von 120 Sekunden nach dem Senden kann eine mitgeschnittene
  Nachricht einem neu gestarteten Empfänger erneut zugestellt werden.
- **Umleitung von Verbindungen.** Wer eine frische Ankündigung abfängt und schneller weitersendet, kann
  Verbindungen kurz auf seine Adresse lenken. Lesen oder fälschen kann er nichts, nur die Zustellung stören.
- **Überlastung.** Es gibt keine Begrenzung für Verbindungen, Ankündigungen oder Rechenzeit je Absender.
- **Lokale Schnittstelle ohne Anmeldung.** Jeder Prozess auf dem Rechner kann veröffentlichen und
  mitlesen.
- **Privater Schlüssel im Klartext.** Die Dateirechte schützen ihn, eine Passphrase gibt es nicht.

## Zustellung

- **Keine Garantie.** Nachrichten an Nodes, die gerade nicht erreichbar sind, gehen verloren. Es gibt keine
  Bestätigung und keinen Zwischenspeicher.
- **Uhren müssen stimmen.** Bei mehr als 2 Minuten Unterschied lehnen sich Nodes gegenseitig ab.
- **Langsame Callbacks bremsen.** Ein Callback blockiert weitere Nachrichten desselben Absenders.
- **Nur IPv4 und nur ein Subnetz.**

## Fehlende Funktionen

- Kein Abbestellen von Topics und kein Zurückziehen eigener Topics zur Laufzeit.
- Externe Programme können über UDP keine Topics anbieten.
- Keine zentrale Verwaltung: Einen Node muss jeder Peer selbst entfernen.
- Die GUI zeigt eingehende Nachrichten nicht an und kann keine senden.

## Wartbarkeit

- `node` ist als Modulname sehr allgemein und kann mit anderen Paketen kollidieren. Ein Paket wie
  `vault_pubsub` wäre sicherer.
