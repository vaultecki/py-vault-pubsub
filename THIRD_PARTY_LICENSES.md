# Lizenzen von Drittanbietern

py-vault-pubsub steht unter der [Apache License 2.0](LICENSE). Das Repository enthält keinen Code von
Dritten. Die folgenden Pakete installiert `pip`; sie behalten ihre eigenen Lizenzen. Die Angaben stammen
aus den Metadaten und Lizenzdateien der genannten Versionen (Stand 26. Dezember 2026).

## Laufzeit

| Paket | Geprüfte Version | Lizenz (SPDX) | Installiert durch |
|---|---|---|---|
| [PyNaCl](https://github.com/pyca/pynacl) | 1.6.2 | Apache-2.0 | immer |
| [cffi](https://github.com/python-cffi/cffi) | 2.1.1 | MIT-0 | PyNaCl |
| [pycparser](https://github.com/eliben/pycparser) | 3.12 | BSD-3-Clause | cffi |

Die fertigen Pakete (Wheels) von PyNaCl enthalten außerdem [libsodium](https://github.com/jedisct1/libsodium)
(ISC).

## GUI

Die GUI nutzt tkinter aus der Python-Standardbibliothek (PSF-2.0) und damit Tcl/Tk (TCL-Lizenz, ähnlich
BSD). Beides kommt mit Python oder aus der Paketverwaltung des Systems und wird nicht von `pip`
installiert.

## Entwicklung

Diese Werkzeuge werden nicht mit dem Projekt ausgeliefert.

| Paket | Geprüfte Version | Lizenz (SPDX) |
|---|---|---|
| [ruff](https://github.com/astral-sh/ruff) | 0.17.8 | MIT |
| [mypy](https://github.com/python/mypy) | 2.5.0 | MIT |
| [pytest](https://github.com/pytest-dev/pytest) | 9.2.0 | MIT |
| [pytest-asyncio](https://github.com/pytest-dev/pytest-asyncio) | 1.5.0 | Apache-2.0 |

## Was bei der Weitergabe gilt

- **Nur der Quellcode dieses Projekts:** Apache-2.0 genügt.
- **Gebündelt** (etwa als Container oder mit PyInstaller): Die Lizenztexte und Copyright-Hinweise aller
  enthaltenen Pakete beilegen, auch die von Python und Tcl/Tk.

Alle Laufzeitabhängigkeiten sind freizügig lizenziert und mit Apache-2.0 vereinbar.

Die Lizenztexte liegen nach der Installation im Ordner `*.dist-info` des jeweiligen Pakets. Diese Übersicht
ist keine Rechtsberatung.

## Aktualisieren

```bash
pip install pip-licenses
pip-licenses --with-urls --format=markdown
```
