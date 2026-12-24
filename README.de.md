# SwitchBot Plug Mini (EU) am eigenen MQTT-Server

[English](README.md) | **Deutsch**

Schaltet einen SwitchBot Plug Mini (EU, W7732300) auf einen eigenen MQTT-Server um. Schalten und Verbrauchswerte laufen danach im Heimnetz, ohne SwitchBot-Cloud. Die Originalfirmware bleibt auf dem Plug, das Gehäuse bleibt zu.

Der Plug hat dafür einen eingebauten, nicht dokumentierten Modus. Die Programme hier richten ihn per Bluetooth ein.

> **Inoffizielles Projekt**, ohne Verbindung zu SwitchBot und ohne Gewähr. Benutzung auf eigenes Risiko. Die Einrichtung setzt den Plug auf Werkszustand zurück.

## Stand

- **Mit Firmware 0.8 funktioniert alles**, erprobt mit zwei Plugs. **Höhere Firmwareversionen sind nicht getestet.** Die Programme zeigen dann einen Hinweis, brechen aber nicht ab.
- Geprüft: Umschalten, Schalten, Messwerte, Verhalten nach Stromausfall einstellen, LED-Anzeige.
- Noch nicht geprüft: Dauerbetrieb über längere Zeit, Genauigkeit der Messwerte, ob Matter danach noch funktioniert.

## Home Assistant

Die passende Integration ist ein eigenes Projekt: **[Switchbot Plug 2 MQTT](https://github.com/masterabc71/switchbot-plug-2-mqtt/blob/main/README.de.md)**. Sie bringt Schalter, Messwerte und die Einstellungen für Stromausfall und LED in Home Assistant.

Dieses Projekt verbindet den Plug mit deinem MQTT-Server, die Integration holt ihn danach in Home Assistant. Also zuerst hier die [Einrichtung](#einrichtung) machen.

## Voraussetzungen

- Windows-PC mit Bluetooth, nah am Plug
- **Python 3.11 oder neuer**, mit dem Python-Launcher `py`. Ältere Versionen gehen nicht, weil PySwitchbot 3.15.1 mindestens 3.11 verlangt.
- MQTT-Server mit TLS, zum Beispiel Mosquitto, und ein eigener Benutzer für die Plugs
- SwitchBot-App und SwitchBot-Konto, nur für die Einrichtung

### Getestete Python-Versionen

| Python | Installation und Tests ohne Plug | Mit echtem Plug |
|---|---|---|
| 3.11.9 | ja | nein |
| 3.14.11 | ja | nein |
| 3.15.3 | ja | ja |

## Vorbereitung

### 1. Zertifikate

Der Plug verbindet sich nur mit TLS und braucht das CA-Zertifikat des Servers (PEM, höchstens 1536 Byte). Eine kleine eigene CA genügt. Unter Linux, die IP-Adresse anpassen:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Plug MQTT CA" -out ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out mqtt.key
openssl req -new -key mqtt.key -subj "/CN=mqtt" -out mqtt.csr
echo "subjectAltName=IP:192.168.1.10" > san.txt
openssl x509 -req -in mqtt.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -sha256 -extfile san.txt -out mqtt.crt
```

`mqtt.crt` und `mqtt.key` gehören in den MQTT-Server, `ca.crt` in diesen Ordner. `ca.key` bleibt geheim und kommt nirgendwohin.

### 2. Konfiguration

`config.example.json` als `config.json` kopieren und Adresse, Port und Benutzer eintragen. Das Passwort fragt das Programm jedes Mal ab, es wird nicht gespeichert.

## Einrichtung

Am besten ohne angeschlossenes Gerät. Die SwitchBot-App dabei schließen, sonst blockiert sie die Bluetooth-Verbindung.

1. `start.cmd` holt den Bluetooth-Schlüssel aus dem SwitchBot-Konto und zeigt die Firmware. Getestet ist 0.8, mit höheren Versionen auf eigenes Risiko.
2. `einrichten.cmd ruecksetzen` setzt den Plug auf Werkszustand. WLAN, Zeitpläne und Schlüssel sind danach gelöscht.
3. Den Plug innerhalb von etwa 10 Minuten in der App neu hinzufügen. Ein angebotenes Firmware-Update am besten ablehnen. App schließen.
4. `start.cmd` holt den neuen Schlüssel.
5. `einrichten.cmd` überträgt die Serverdaten und schaltet um.
6. **Plug aus- und wieder einstecken.** Vorher verbindet er sich nicht.

Zur Kontrolle zeigt `einrichten.cmd mitlesen` die Meldungen des Plugs. `abfragen`, `ein` und `aus` testen Messwerte und Schalten.

Für Home Assistant danach die [Integration](https://github.com/masterabc71/switchbot-plug-2-mqtt/blob/main/README.de.md) installieren. Ein Plug meldet sich nur beim Einschalten. Zeigt die Integration ihn nicht an, kurz aus- und wieder einstecken oder die Bluetooth-MAC von Hand eingeben.

### Befehle

Die Ausgaben der Programme sind englisch, die Befehle deutsch. Rückfragen bestätigst du mit `YES` oder `RESET`, das Speichern des Schlüssels mit `y`.

| Befehl | Wirkung |
|---|---|
| `start.cmd` | Schlüssel holen und Plug auslesen, ändert nichts am Plug |
| `einrichten.cmd` | Serverdaten übertragen und umschalten |
| `einrichten.cmd ruecksetzen` | Werkszustand |
| `einrichten.cmd status` | Plug über Bluetooth auslesen |
| `einrichten.cmd mitlesen` | MQTT-Meldungen anzeigen |
| `einrichten.cmd abfragen` | Schaltzustand und Messwerte über MQTT |
| `einrichten.cmd ein` / `aus` | über MQTT schalten |
| `einrichten.cmd zurueck` | Serverdaten löschen, siehe unten |

### Warum das Zurücksetzen nötig ist

Fehlt im Speicher des Plugs ein bestimmter Eintrag (`lg-connserv`), verwirft die Firmware nach meiner Code-Analyse beim Start das CA-Zertifikat. Der Plug ist dann im WLAN, meldet sich aber nie beim MQTT-Server, und die LED blinkt. Das Zurücksetzen legt den Eintrag an.

## Bitte beachten

- **`einrichten.cmd zurueck` nur benutzen, wenn du den eigenen MQTT-Server aufgeben willst.** Es löscht auch den Eintrag oben, danach ist die ganze Einrichtung samt App neu nötig.
- **Firmware-Updates möglichst vermeiden**, weil höhere Versionen als 0.8 nicht getestet sind. Version 0.11 verwirft laut Code das CA-Zertifikat genauso, wenn der Eintrag oben fehlt.
- Laut Code prüft der Plug das Serverzertifikat nicht streng. Das MQTT-Passwort deshalb nirgends sonst verwenden.
- `schluessel.json` enthält den Bluetooth-Schlüssel im Klartext, wenn du ihn speichern lässt. Die Datei steht in `.gitignore`.
- `registrieren` war im Test nicht nötig, `reparieren` hat nicht geholfen. Beide sind nur für Versuche da.

## Protokoll

Aufbau der MQTT-Nachrichten, Befehle und Messwerte: [docs/PROTOKOLL.md](docs/PROTOKOLL.md)

## Tests

Laufen ohne Bluetooth, Netzwerk und Plug:

```powershell
.venv\Scripts\python.exe -m unittest discover tests
```

## Lizenz

[MIT](LICENSE)
