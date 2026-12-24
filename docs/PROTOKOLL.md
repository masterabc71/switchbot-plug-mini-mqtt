# MQTT-Protokoll des Plug Mini (EU), Firmware 0.8

[English](PROTOCOL.md) | **Deutsch**

Ermittelt durch Analyse der Firmware. Die Spalte „Geprüft“ zeigt, was am echten Plug bestätigt ist.

In den Beispielen steht `AABBCCDDEEFF` für die Bluetooth-MAC des Plugs ohne Doppelpunkte. Sie ist nach dem Hinzufügen in der App auch die `<ID>` in den Themen.

## Themen

| Richtung | Thema |
|---|---|
| Befehl an den Plug | `switchlink/<ID>/app_to_link`, QoS 0, **ohne Retain** |
| Antwort des Plugs | `switchlink/<ID>/link_to_app` |
| Status, unaufgefordert | `$aws/rules/bi_wifi_data_report/switchlink/<ID>/link_to_shadow` |
| Verbrauch, unaufgefordert | `$aws/rules/bi_plug_report_power_consumption_v1/switchlink/<ID>/link_to_history` |

- Ein Abo auf `#` zeigt Themen mit `$` am Anfang nicht. Dafür `$aws/rules/#` abonnieren.
- Der Plug-Benutzer muss auf `$aws/rules/#` senden dürfen.
- Laufende Werte gibt es nur auf Anfrage.

## Nachricht

`BCD FF0100` + Länge des Rests (3 Hexstellen) + Leerzeichen + laufende Nummer (2 Hexstellen) + MAC + Länge des Befehls in Zeichen (2 Hexstellen) + Befehl

| Zweck | Beispiel |
|---|---|
| Schaltzustand | `BCD FF0100018 01AABBCCDDEEFF08570f7181` |
| Einschalten | `BCD FF010001c 03AABBCCDDEEFF0c570f70010100` |
| LED dunkel | `BCD FF010001a 05AABBCCDDEEFF0a570f700202` |

**Antwort**, Zeichen ab 0 gezählt: 14–15 = Nummer der Anfrage, 16–27 = MAC, ab 28 die Antwortbytes in Hex. Byte 0 = `01` heißt Erfolg. Alle Antworten kommen auf demselben Thema an, deshalb nach der Nummer zuordnen.

## Befehle

| Zweck | Befehl | Geprüft |
|---|---|---|
| Schaltzustand | `570f7181`: Byte 2 Bit `0x80` = ein, Byte 16 / 10 = Firmware | ja |
| Messwerte | `570f710600` + jetzt + Startzeit, je 4 Byte Unixzeit | ja |
| Ein / Aus | `570f70010100` / `570f70010000` | ja |
| Umschalten | `570f70010200` | nein |
| Nach Stromausfall setzen | `570f7010` + Wert + `ff`: `00` ein, `01` aus, `02` letzter Zustand | ja |
| Nach Stromausfall lesen | `570f7010ffff`: Byte 1 = Wert | ja |
| LED leuchtet, wenn eingeschaltet | `570f700201` | ja |
| LED bleibt dunkel | `570f700202` | ja |
| LED lesen | `570f7102`: Byte 1 = `01` an, `00` aus | ja |
| Nach Zeit ausschalten | `570f70050001` + Zeit (3 Byte, vermutlich Sekunden) + `0000` | nein |
| Nach Zeit einschalten | `570f70050001` + Zeit (3 Byte) + `0100` | nein |
| Countdown abbrechen / lesen | `570f70050000` / `570f710500` | nein |

- „Geprüft“ bei „Nach Stromausfall“ heißt: Setzen und Zurücklesen. Der Wert `03` ist ein Sonderfall, nicht verwenden.
- Bei der LED gelten nur `01` und `02`. Andere Werte bestätigt der Plug auch, ändert aber nichts. Statussignale können weiter blinken.

### Messwerte

| Bytes | Wert | Umrechnung |
|---|---|---|
| 1–3 | Verbrauch seit der Startzeit | / 60000 = kWh |
| 4–6 | Verbrauch in den 24 Stunden davor | / 60000 = kWh |
| 7–8 | Einschaltdauer seit der Startzeit | Minuten |
| 9–10 | Spannung | / 10 = V |
| 11–12 | Strom | / 1000 = A |
| 13–14 | Leistung | / 10 = W |

Die Programme nehmen als Startzeit Mitternacht UTC. Laut Code sind andere Startzeiten möglich, zum Beispiel die lokale Mitternacht. Der Plug merkt sich etwa 4 Tage in Halbstundenschritten.

## Nicht verwenden

| Befehl | Grund |
|---|---|
| `57000d…` | enthält Werksreset und Werkstest, die sich nur in einer Ziffer unterscheiden |
| `570f9440` | löscht die MQTT-Einrichtung |
| `570f7008…` | ändert den Überlastschutz, **Brandgefahr** |

## Einrichtung über Bluetooth

Verschlüsselt über [PySwitchbot](https://github.com/sblibs/pySwitchbot). Mehrbyte-Werte hier Little Endian.

| Zweck | Befehl |
|---|---|
| Modus lesen | `570f0cff`: `20` = eigener Server, `00` = SwitchBot-Standard |
| CA schreiben | Kopf `570f96ff` + Länge (2 Byte) + Bytesumme (4 Byte), dann `570f96` + Folgenummer ab `00` + Block |
| CA prüfen | `570f97`: Byte 1 = `01` wenn vorhanden, 2–5 = Bytesumme |
| Adresse schreiben | Kopf `570f98ff` + Länge (1 Byte) + Port (2 Byte), dann `570f98` + Folgenummer + Block |
| Adresse prüfen | `570f99ff`: Byte 1 = Länge, 2–3 = Port |
| Benutzer / Passwort schreiben | `570f9a` / `570f9c` + Gesamtlänge + Folgenummer + Block |
| Eigenen Server aktivieren | `570f0c20`: `01` = angenommen, `02` = Angaben fehlen |

Blöcke höchstens 12 Byte, größere könnten einen Puffer im Plug überschreiben. CA höchstens 1536 Byte, Adresse 96 Byte, Benutzer und Passwort je 64 Byte.
