"""Stellt einen SwitchBot Plug Mini (EU) auf den eigenen MQTT-Server um.

  einrichten   Serverdaten uebertragen, pruefen und nach Rueckfrage umschalten
  registrieren einmalige Freigabe fuer MQTT durch diesen PC statt durch SwitchBot
  reparieren   Experiment, half im Test nicht: siehe README
  zurueck      Serverdaten loeschen. Danach ist die ganze Einrichtung samt App neu noetig
  ruecksetzen  auf Werkszustand, danach muss der Plug neu in die SwitchBot-App
  status       nur lesen
  mitlesen     MQTT-Meldungen der Plugs anzeigen
  ein, aus     Plug ueber MQTT schalten
  abfragen     Schaltzustand und Messwerte ueber MQTT lesen
"""
import argparse
import asyncio
import datetime
import getpass
import json
import queue
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import paho.mqtt.client as mqtt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from switchbot import SwitchbotModel
from switchbot.devices.relay_switch import SwitchbotRelaySwitch

import plug_test

ORDNER = Path(__file__).resolve().parent
KONFIG = ORDNER / "config.json"  # Vorlage: config.example.json
_k = json.loads(KONFIG.read_text("utf-8")) if KONFIG.exists() else {}
CA_DATEI = ORDNER / _k.get("ca_datei", "ca.crt")
CA_MAX = 1536  # Grenze der Firmware
MITSCHNITT = ORDNER / "mqtt_mitschnitt.txt"
IDS = ORDNER / "plug_ids.json"  # selbst vergebene IDs, nicht geheim
ALTE_SCHLUESSEL = ORDNER / "schluessel_alt.json"  # nach 'ruecksetzen' ungueltig
REG_PORT = 18080  # Webserver auf diesem PC, nur waehrend der Registrierung
OHNE_AUSWAHL = ("mitlesen",)  # zeigt die Meldungen aller Plugs
UEBER_MQTT = ("ein", "aus", "abfragen")
HOST, PORT, BENUTZER = _k.get("host", ""), _k.get("port", 8883), _k.get("benutzer", "")
OHNE_SERVER = ("ruecksetzen", "zurueck", "status")  # brauchen keine config.json
# Speichergroessen fuer 'reparieren'. Keine ist ein Vielfaches von 192, siehe halte_speicher.
PROBEN = (671, 1535, 1100, 577)
FIRMWARE = 0.8  # damit getestet, bei anderen Versionen erscheint nur ein Hinweis
_gemeldet = set()  # Firmware-Hinweis nur einmal je Version zeigen
THEMEN = [("$aws/rules/#", 0), ("switchlink/#", 0)]
BLOCK = 12  # groessere Bloecke koennten den Puffer im Plug ueberschreiben

# Nur diese Befehle darf das Programm ueber Bluetooth senden. Schalten und Update sind nicht dabei.
ERLAUBT = (
    r"570f7181", r"570f0cff", r"570f97", r"570f99(ff|0[0-9a-f])",
    r"570f9b0[0-9a-f]", r"570f9d0[0-9a-f]",
    r"570f96ff[0-9a-f]{12}", r"570f96(?!ff)[0-9a-f]{2}([0-9a-f]{2}){1,12}",
    r"570f98ff[0-9a-f]{6}", r"570f98(?!ff)[0-9a-f]{2}([0-9a-f]{2}){1,12}",
    r"570f9[ac][0-9a-f]{4}([0-9a-f]{2}){1,12}",
    r"570f0c20", r"570f9440",
    # Registrierung: Adresse schreiben/lesen, Kennwort schreiben/lesen, starten
    r"570f140000[0-9a-f]{4}([0-9a-f]{2}){9}", r"570f140[1-9]([0-9a-f]{2}){12}", r"570f150[0-9]",
    r"570f16200[0-2]([0-9a-f]{2}){1,12}", r"570f170[0-2]", r"570f18",
)

# Nur diese Befehle darf das Programm ueber MQTT senden.
MQTT_ERLAUBT = (r"570f70010[01]00", r"570f7181", r"570f710600[0-9a-f]{16}")


class Fehler(Exception):
    pass


class KeinMqtt(Fehler):
    """Zertifikat abgeholt, aber keine Antwort ueber MQTT."""


async def sende(plug, befehl: str, zweck: str) -> bytes:
    """Sendet einen erlaubten Befehl. Fehlertexte enthalten nie den Inhalt."""
    if not any(re.fullmatch(m, befehl) for m in ERLAUBT):
        raise PermissionError(f"Befehl nicht erlaubt ({zweck})")
    d = bytes(await plug._send_command(befehl) or b"")
    if not d or d[0] != 1:
        raise Fehler(f"{zweck}: Plug antwortet mit {d[:1].hex() or 'nichts'}")
    return d


def bloecke(daten: bytes) -> list[bytes]:
    return [daten[i:i + BLOCK] for i in range(0, len(daten), BLOCK)]


async def schreibe_bloecke(plug, kopf: str, daten: bytes, zweck: str) -> None:
    for nr, block in enumerate(bloecke(daten)):
        d = await sende(plug, f"{kopf}{nr:02x}{block.hex()}", zweck)
        if len(d) > 1 and d[1] == 2:
            raise Fehler(f"{zweck}: falsche Reihenfolge bei Paket {nr}")


async def lies_text(plug, code: str, laenge: int, zweck: str) -> bytes:
    """Liest Adresse (99), Benutzer (9b) oder Passwort (9d) zurueck."""
    teile = b""
    for nr in range((laenge + BLOCK - 1) // BLOCK):
        d = await sende(plug, f"570f{code}{nr:02x}", zweck)
        if len(d) < 3 or d[1] != laenge or d[2] != nr:
            raise Fehler(f"{zweck}: Laenge oder Paketnummer stimmt nicht")
        teile += d[3:3 + min(BLOCK, laenge - nr * BLOCK)]
    return teile


async def setze_ca(plug, ca: bytes) -> None:
    summe = sum(ca)
    await sende(plug, "570f96ff" + len(ca).to_bytes(2, "little").hex()
                + summe.to_bytes(4, "little").hex(), "CA-Kopf")
    await schreibe_bloecke(plug, "570f96", ca, "CA")
    d = await sende(plug, "570f97", "CA pruefen")
    if len(d) < 6 or d[1] != 1 or int.from_bytes(d[2:6], "little") != summe:
        raise Fehler("CA: Pruefsumme im Plug stimmt nicht")


async def setze_adresse(plug, host: bytes, port: int) -> None:
    await sende(plug, f"570f98ff{len(host):02x}" + port.to_bytes(2, "little").hex(), "Adresse-Kopf")
    await schreibe_bloecke(plug, "570f98", host, "Adresse")
    d = await sende(plug, "570f99ff", "Adresse pruefen")
    if len(d) < 4 or d[1] != len(host) or int.from_bytes(d[2:4], "little") != port:
        raise Fehler("Adresse: Laenge oder Port im Plug stimmt nicht")
    if await lies_text(plug, "99", len(host), "Adresse pruefen") != host:
        raise Fehler("Adresse: Text im Plug stimmt nicht")


async def setze_text(plug, schreib: str, lese: str, wert: bytes, zweck: str) -> None:
    await schreibe_bloecke(plug, f"570f{schreib}{len(wert):02x}", wert, zweck)
    if await lies_text(plug, lese, len(wert), f"{zweck} pruefen") != wert:
        raise Fehler(f"{zweck}: Wert im Plug stimmt nicht")


async def mit_wiederholung(zweck: str, aufgabe) -> None:
    for versuch in (1, 2, 3):
        try:
            await aufgabe()
            print(f"  {zweck}: uebertragen und geprueft")
            return
        except PermissionError:
            raise
        except Exception as e:
            if versuch == 3:
                raise
            print(f"  {zweck}: Versuch {versuch} fehlgeschlagen ({type(e).__name__}: {e}), neu ...")
            await asyncio.sleep(1)


async def lies_modus(plug) -> int:
    d = await sende(plug, "570f0cff", "Modus lesen")
    if len(d) < 2:
        raise Fehler("Modus: Antwort zu kurz")
    return d[1]


async def pruefe_firmware(plug) -> None:
    d = await sende(plug, "570f7181", "Grunddaten")
    if len(d) < 17:
        raise Fehler("Grunddaten: Antwort zu kurz")
    version = d[16] / 10
    if version != FIRMWARE and version not in _gemeldet:
        _gemeldet.add(version)
        print(f"HINWEIS: Der Plug hat Firmware {version}. Getestet ist nur {FIRMWARE}, "
              "mit anderen Versionen auf eigenes Risiko.")


async def richte_ein(plug, ca: bytes, passwort: bytes, frage=input) -> bool:
    await pruefe_firmware(plug)
    modus = await lies_modus(plug)
    if modus not in (0x00, 0x20):
        raise Fehler(f"Unerwarteter Ausgangsmodus 0x{modus:02x}, Abbruch")
    if modus == 0x20:
        raise Fehler("Der Plug nutzt schon einen eigenen Server. Zum Aendern erst 'zurueck'.")
    host = HOST.encode()
    print("Uebertrage Serverdaten (noch ohne Umschalten) ...")
    await mit_wiederholung("CA-Zertifikat", lambda: setze_ca(plug, ca))
    await mit_wiederholung("Adresse und Port", lambda: setze_adresse(plug, host, PORT))
    await mit_wiederholung("Benutzer", lambda: setze_text(plug, "9a", "9b", BENUTZER.encode(), "Benutzer"))
    await mit_wiederholung("Passwort", lambda: setze_text(plug, "9c", "9d", passwort, "Passwort"))

    print("\nJetzt kommt das Umschalten. Danach sind SwitchBot-Cloud und App-Fernzugriff")
    print("fuer diesen Plug wahrscheinlich weg. 'zurueck' macht eine neue Einrichtung samt App noetig.")
    antwort = await asyncio.to_thread(frage, "Umschalten? Dafuer JA eintippen: ")
    if antwort.strip() != "JA":
        print("Nicht umgeschaltet. Die Serverdaten bleiben ungenutzt im Plug,")
        print("'einrichten.cmd zurueck' loescht sie.")
        return False
    d = bytes(await plug._send_command("570f0c20") or b"")
    if d[:1] != b"\x01":
        raise Fehler(f"Umschalten abgelehnt (Antwort {d[:1].hex() or 'keine'})")
    if await lies_modus(plug) != 0x20:
        raise Fehler("Umschalten nicht uebernommen")
    print("Umgeschaltet: Modus 0x20 (eigener MQTT-Server).")
    return True


async def setze_zurueck(plug) -> None:
    await sende(plug, "570f9440", "Zuruecksetzen")
    if (m := await lies_modus(plug)) != 0:
        raise Fehler(f"Modus ist noch 0x{m:02x}")
    print("Zurueckgesetzt: Modus 0x00 (SwitchBot-Standard).")
    print("Plug kurz aus der Steckdose ziehen, dann in der SwitchBot-App pruefen.")


def lies_ca() -> bytes:
    if not CA_DATEI.exists():
        raise Fehler(f"CA-Datei fehlt: {CA_DATEI}")
    ca = CA_DATEI.read_bytes()
    if len(ca) > CA_MAX:
        raise Fehler(f"CA-Datei ist zu gross: {len(ca)} Byte, erlaubt sind {CA_MAX}")
    try:
        anzahl = len(x509.load_pem_x509_certificates(ca))
    except ValueError as e:
        raise Fehler("CA-Datei ist kein gueltiges PEM-Zertifikat") from e
    if anzahl != 1 or b"PRIVATE KEY" in ca:
        raise Fehler("CA-Datei muss genau ein Zertifikat und keinen Schluessel enthalten")
    return ca


def pruefe_konfig() -> None:
    if not HOST or not BENUTZER:
        raise Fehler("config.json fehlt oder ist unvollstaendig. Vorlage: config.example.json")
    if len(HOST.encode()) > 96 or "/" in HOST or not 1 <= len(BENUTZER.encode()) <= 64:
        raise Fehler("config.json: host nur als Name oder IP (hoechstens 96 Byte), benutzer hoechstens 64 Byte")
    if not isinstance(PORT, int) or not 1 <= PORT <= 65535:
        raise Fehler("config.json: port muss eine Zahl von 1 bis 65535 sein")


def frage_passwort() -> str:
    p = getpass.getpass(f"MQTT-Passwort fuer '{BENUTZER}' (unsichtbar): ")
    if not 1 <= len(p.encode()) <= 64:
        raise Fehler("Das Passwort muss 1 bis 64 Byte lang sein")
    return p


def mqtt_client(passwort: str) -> mqtt.Client:
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    c.username_pw_set(BENUTZER, passwort)
    c.tls_set_context(ssl.create_default_context(cafile=str(CA_DATEI)))
    return c


def pruefe_mqtt(passwort: str) -> None:
    ergebnis = []
    c = mqtt_client(passwort)
    c.on_connect = lambda _c, _u, _f, grund, _p: ergebnis.append(grund)
    c.connect(HOST, PORT, 20)
    ende = time.monotonic() + 10
    while not ergebnis and time.monotonic() < ende:
        c.loop(0.2)
    c.disconnect()
    if not ergebnis or ergebnis[0].is_failure:
        raise Fehler(f"MQTT-Anmeldung fehlgeschlagen: {ergebnis[0] if ergebnis else 'keine Antwort'}")
    print("MQTT-Anmeldung mit diesem Passwort: ok")


def lies_mit(passwort: str, minuten: float) -> int:
    anzahl = 0

    def verbunden(c, _u, _f, grund, _p):
        print("Verbunden, warte auf Meldungen ..." if not grund.is_failure else f"Fehler: {grund}")
        c.subscribe(THEMEN)

    def meldung(_c, _u, m):
        nonlocal anzahl
        anzahl += 1
        text = m.payload.decode("utf-8", "backslashreplace")
        zeile = f"{time.strftime('%H:%M:%S')} {m.topic}\n    {text}"
        print(zeile)
        with MITSCHNITT.open("a", encoding="utf-8") as f:
            f.write(zeile + "\n")

    c = mqtt_client(passwort)
    c.on_connect, c.on_message = verbunden, meldung
    c.connect(HOST, PORT, 30)
    c.loop_start()
    print(f"Lese {minuten:g} Minuten mit, Abbruch mit Strg+C.")
    try:
        time.sleep(minuten * 60)
    except KeyboardInterrupt:
        pass
    finally:
        c.loop_stop()
        c.disconnect()
    print(f"{anzahl} Meldungen" + (", gespeichert in mqtt_mitschnitt.txt" if anzahl else ""))
    return anzahl


def baue_nachricht(mac: str, nr: int, befehl: str) -> str:
    """Aufbau laut Firmware 0.8: Kopf, Laenge, laufende Nummer, MAC, Befehlslaenge, Befehl."""
    if not any(re.fullmatch(m, befehl) for m in MQTT_ERLAUBT):
        raise PermissionError("MQTT-Befehl nicht erlaubt")
    rest = f"{nr & 0xff:02x}{mac}{len(befehl):02x}{befehl}"
    return f"BCD FF0100{len(rest):03x} {rest}"


def lies_antwort(text: str, mac: str, nr: int) -> bytes | None:
    """Gibt die Antwortbytes zurueck, oder None, wenn die Meldung nicht dazu gehoert."""
    m = re.fullmatch(r"BCD .{9} ([0-9a-f]{2})([0-9a-f]{12})((?:[0-9a-f]{2})+)", text.strip("\0\r\n "), re.I)
    if not m or int(m[1], 16) != nr & 0xff or m[2].lower() != mac.lower():
        return None
    return bytes.fromhex(m[3])


def finde_id(mac: str) -> str:
    """Sucht die SwitchBot-ID des Plugs im Mitschnitt."""
    if IDS.exists() and (eigene := json.loads(IDS.read_text(encoding="utf-8")).get(mac.upper())):
        return eigene
    alle, passend = set(), set()
    if MITSCHNITT.exists():
        thema_id = None
        for zeile in MITSCHNITT.read_text(encoding="utf-8").splitlines():
            if m := re.match(r"\d\d:\d\d:\d\d \S*switchlink/([^/\s]+)/", zeile):
                thema_id = m[1]
                alle.add(thema_id)
            elif thema_id and mac.lower() in zeile.lower().replace(":", ""):
                passend.add(thema_id)
    # Eine ID in Form einer fremden MAC gehoert zu einem anderen Plug
    alle = {i for i in alle if i.upper() == mac.upper() or not re.fullmatch(r"[0-9A-Fa-f]{12}", i)}
    for menge in (passend, alle):
        if len(menge) == 1:
            return menge.pop()
    if not alle:
        raise Fehler("Von diesem Plug gibt es noch keine Meldung. Erst 'einrichten.cmd mitlesen' laufen lassen.")
    raise Fehler(f"Mehrere IDs im Mitschnitt: {', '.join(sorted(alle))}. Bitte mit --id auswaehlen.")


class MqttPlug:
    """Schickt einem Plug Befehle ueber den eigenen MQTT-Server."""

    def __init__(self, passwort: str, adresse: str, geraete_id: str):
        self.mac = adresse.replace(":", "")
        self.thema = f"switchlink/{geraete_id}/app_to_link"
        self.nr = int(time.time()) & 0xff
        self.eingang, self.bereit = queue.Queue(), queue.Queue()
        self.c = mqtt_client(passwort)
        self.c.on_connect = lambda c, _u, _f, g, _p: (
            self.bereit.put(str(g)) if g.is_failure
            else c.subscribe(f"switchlink/{geraete_id}/link_to_app"))
        self.c.on_subscribe = lambda _c, _u, _m, codes, _p: self.bereit.put(
            "Abonnement abgelehnt" if codes[0].is_failure else "")
        self.c.on_message = lambda _c, _u, m: self.eingang.put(m.payload.decode("ascii", "replace"))

    def __enter__(self):
        self.c.connect(HOST, PORT, 30)
        self.c.loop_start()
        try:
            fehler = self.bereit.get(timeout=10)
        except queue.Empty:
            fehler = "keine Antwort vom Server"
        if fehler:
            self.__exit__()
            raise Fehler(f"MQTT: {fehler}")
        return self

    def __exit__(self, *_):
        self.c.disconnect()
        self.c.loop_stop()

    def sende(self, befehl: str, zweck: str, warten: float = 8) -> bytes:
        self.nr += 1
        self.c.publish(self.thema, baue_nachricht(self.mac, self.nr, befehl), qos=0, retain=False)
        ende = time.monotonic() + warten
        while (rest := ende - time.monotonic()) > 0:
            try:
                d = lies_antwort(self.eingang.get(timeout=rest), self.mac, self.nr)
            except queue.Empty:
                break
            if d is None:
                continue
            if d[0] != 1:
                raise Fehler(f"{zweck}: Plug antwortet mit {d[:1].hex()}")
            return d
        raise Fehler(f"{zweck}: keine Antwort vom Plug")

    def ist_ein(self) -> bool:
        d = self.sende("570f7181", "Schaltzustand")
        if len(d) < 3:
            raise Fehler("Schaltzustand: Antwort zu kurz")
        return bool(d[2] & 0x80)

    def schalte(self, ein: bool) -> None:
        self.sende(f"570f70010{int(ein)}00", "Schalten")
        ende = time.monotonic() + 5
        while self.ist_ein() != ein:
            if time.monotonic() > ende:
                raise Fehler("Befehl angenommen, aber der Schaltzustand hat sich nicht geaendert")
            time.sleep(0.5)
        print(f"Plug ist jetzt {'EIN' if ein else 'AUS'} (vom Plug bestaetigt).")

    def frage_ab(self) -> None:
        ein = self.ist_ein()
        jetzt = int(time.time())
        d = self.sende(f"570f710600{jetzt:08x}{jetzt // 86400 * 86400:08x}", "Messwerte")
        if len(d) < 15:
            raise Fehler("Messwerte: Antwort zu kurz")
        m = plug_test.werte_messung_aus(d)
        print(f"{time.strftime('%H:%M:%S')}  {'EIN' if ein else 'AUS'}  {m['leistung_w']:.1f} W  "
              f"{m['spannung_v']:.1f} V  {m['strom_a']:.3f} A  heute {m['heute_kwh']:.3f} kWh")


def ueber_mqtt(aktion: str, passwort: str, adresse: str, geraete_id: str, alle: float, minuten: float) -> None:
    with MqttPlug(passwort, adresse, geraete_id) as plug:
        print(f"Plug {adresse}, ID {geraete_id}")
        if aktion != "abfragen":
            plug.schalte(aktion == "ein")
            return
        ende = time.monotonic() + minuten * 60
        while True:
            try:
                plug.frage_ab()
            except Fehler as e:
                if not alle:
                    raise
                print(f"{time.strftime('%H:%M:%S')}  {e}")
            if not alle or time.monotonic() + alle > ende:
                return
            time.sleep(alle)


def baue_registrierung(geraete_id: str) -> bytes:
    """Antwort im Aufbau, den Firmware 0.8 erwartet. Reihenfolge und Laengen sind wichtig:
    Der Plug sucht feste Textstuecke und prueft die Puffergrenzen nicht selbst."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, geraete_id)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(datetime.datetime(2037, 1, 1, tzinfo=datetime.timezone.utc))
            .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    felder = {
        "sn": geraete_id, "clientID": geraete_id,
        "cert": cert.public_bytes(pem).decode(),
        "privateKey": key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.NoEncryption()).decode(),
        "mqttEndpoint": HOST,
    }
    grenzen = {"sn": 32, "clientID": 100, "cert": 1023, "privateKey": 511, "mqttEndpoint": 125}
    for feld, grenze in grenzen.items():
        if not 1 <= len(json.dumps(felder[feld])) - 2 <= grenze:
            raise Fehler(f"Registrierung: {feld} ist zu lang fuer den Plug")
    antwort = json.dumps({"resultCode": 200, "data": {**felder, "port": PORT}}, separators=(",", ":")).encode()
    if len(antwort) > 2000:
        raise Fehler("Registrierung: Antwort ist zu gross fuer den Plug")
    return antwort


class RegServer:
    """Kleiner Webserver, der genau einem Plug mit dem richtigen Kennwort antwortet."""

    def __init__(self, ip: str, mac: str, geraete_id: str):
        self.kennwort = secrets.token_hex(16)
        self.abgeholt = threading.Event()
        antwort, kennwort, abgeholt = baue_registrierung(geraete_id), self.kennwort, self.abgeholt

        class Anfrage(BaseHTTPRequestHandler):
            timeout = 10

            def do_POST(self):
                try:
                    laenge = int(self.headers.get("Content-Length", 0))
                    d = json.loads(self.rfile.read(laenge)) if 0 < laenge <= 1000 else {}
                    ok = (self.path == "/plug" and d.get("deviceID", "").upper() == mac.upper()
                          and secrets.compare_digest(d.get("token", ""), kennwort))
                except (ValueError, AttributeError, TypeError):
                    ok = False
                if not ok:
                    self.send_error(403)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(antwort)))
                self.end_headers()
                self.wfile.write(antwort)
                abgeholt.set()

            def log_message(self, *_):
                pass

        self.server = HTTPServer((ip, REG_PORT), Anfrage)
        self.url = f"http://{ip}:{self.server.server_port}/plug"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()


def eigene_ip() -> str:
    """Adresse dieses PCs in dem Netz, in dem der MQTT-Server steht."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((HOST, PORT))
        return s.getsockname()[0]


async def setze_reg_adresse(plug, url: str) -> None:
    # Paket 0 traegt 9 Zeichen, alle weiteren 12. Der Plug kopiert ab Paket 1 mehr als
    # gesendet, deshalb muss immer mindestens ein Nullbyte hinter der Adresse stehen.
    daten = url.encode()
    laenge = len(daten)
    daten += bytes(1)
    daten += bytes(-(len(daten) - 9) % 12)
    teile = [daten[:9]] + [daten[i:i + 12] for i in range(9, len(daten), 12)]
    if laenge < 10 or len(teile) > 10:
        raise Fehler("Registrierung: Adresse hat eine unpassende Laenge")
    for nr, teil in enumerate(teile):
        kopf = "0000" + laenge.to_bytes(2, "big").hex() if nr == 0 else f"{nr:02x}"
        await sende(plug, f"570f14{kopf}{teil.hex()}", "Registrieradresse")
    for i in range(0, laenge, 12):
        d = await sende(plug, f"570f15{i // 12:02x}", "Registrieradresse pruefen")
        soll = (url.encode() + bytes(1))[i:i + 12]
        if d[1:1 + len(soll)].ljust(len(soll), bytes(1)) != soll:
            raise Fehler("Registrieradresse: Text im Plug stimmt nicht")


async def setze_reg_kennwort(plug, kennwort: str) -> None:
    daten = kennwort.encode()
    for nr, teil in enumerate(bloecke(daten)):
        await sende(plug, f"570f16{len(daten):02x}{nr:02x}{teil.hex()}", "Einmal-Kennwort")
    for nr, teil in enumerate(bloecke(daten)):
        d = await sende(plug, f"570f17{nr:02x}", "Einmal-Kennwort pruefen")
        if d[1:1 + len(teil)] != teil:
            raise Fehler("Einmal-Kennwort: Wert im Plug stimmt nicht")


async def registriere(plug, server: RegServer, frage=input) -> bool:
    await pruefe_firmware(plug)
    if await lies_modus(plug) != 0x20:
        raise Fehler("Der Plug ist nicht auf den eigenen Server umgestellt. Erst 'einrichten'.")
    print("\nDer Plug holt sich jetzt einmalig Zertifikat und ID von diesem PC, nicht von SwitchBot.")
    print("Eine vorhandene SwitchBot-Registrierung wird dabei ersetzt.")
    antwort = await asyncio.to_thread(frage, "Registrieren? Dafuer JA eintippen: ")
    if antwort.strip() != "JA":
        print("Nichts geaendert.")
        return False
    await mit_wiederholung("Registrieradresse", lambda: setze_reg_adresse(plug, server.url))
    await mit_wiederholung("Einmal-Kennwort", lambda: setze_reg_kennwort(plug, server.kennwort))
    await sende(plug, "570f18", "Registrierung starten")
    print("Registrierung gestartet.")
    return True


def merke_id(mac: str, geraete_id: str) -> None:
    ids = json.loads(IDS.read_text(encoding="utf-8")) if IDS.exists() else {}
    ids[mac.upper()] = geraete_id
    IDS.write_text(json.dumps(ids, indent=2), encoding="utf-8")


def warte_auf_plug(passwort: str, adresse: str, geraete_id: str, sekunden: float) -> None:
    print("Warte, bis der Plug ueber MQTT antwortet ...")
    ende = time.monotonic() + sekunden
    with MqttPlug(passwort, adresse, geraete_id) as plug:
        while True:
            try:
                plug.frage_ab()
                print("Der Plug ist mit deinem MQTT-Server verbunden.")
                return
            except Fehler:
                if time.monotonic() > ende:
                    raise KeinMqtt("Zertifikat abgeholt, aber der Plug antwortet nicht ueber MQTT. "
                                 "Bitte im Mosquitto-Protokoll nach der Adresse des Plugs suchen.") from None


def registrierung(adresse: str, passwort: str, warten_http: float = 180, warten_mqtt: float = 120,
                  funk=None) -> None:
    mac = adresse.replace(":", "")
    geraete_id = f"plug-{mac.lower()}"
    with RegServer(eigene_ip(), mac, geraete_id) as server:
        print(f"Webserver auf diesem PC: {server.url}")
        print("Falls Windows fragt: Zugriff im privaten Netzwerk erlauben.")
        if not asyncio.run((funk or bluetooth)("registrieren", adresse, b"", "", server)):
            return
        print("Warte, bis der Plug das Zertifikat abholt ...")
        if not server.abgeholt.wait(warten_http):
            raise Fehler(f"Der Plug hat sich nicht gemeldet. Blockiert die Windows-Firewall Port {REG_PORT}?")
        print("Der Plug hat Zertifikat und ID abgeholt.")
        merke_id(mac, geraete_id)
        warte_auf_plug(passwort, adresse, geraete_id, warten_mqtt)


WERKSRESET = "57000d04"  # steht absichtlich nicht in ERLAUBT


async def werksreset(plug, frage=input) -> bool:
    """Loescht WLAN, Zeitplaene, Serverdaten und Schluessel, legt dabei 'lg-connserv' an."""
    await pruefe_firmware(plug)
    print("\nDer Plug wird auf Werkszustand gesetzt. WLAN, Zeitplaene, Serverdaten und der")
    print("Bluetooth-Schluessel werden geloescht. Das laesst sich nicht rueckgaengig machen.")
    print("Danach muss der Plug neu in die SwitchBot-App, sonst kommt dieses Programm nicht mehr heran.")
    antwort = await asyncio.to_thread(frage, "Fortfahren? Dafuer RUECKSETZEN eintippen: ")
    if antwort.strip() != "RUECKSETZEN":
        print("Nichts geaendert.")
        return False
    try:
        d = bytes(await asyncio.wait_for(plug._send_command(WERKSRESET, 0), 30) or b"")
    except Exception as e:  # der Plug kann die Verbindung dabei trennen
        print(f"  Keine Bestaetigung ({type(e).__name__}), pruefe gleich nach.")
        return True
    if d and d[0] != 1:
        raise Fehler(f"Ruecksetzen abgelehnt (Antwort {d[:1].hex()})")
    print("  Befehl gesendet.")
    return True


async def alter_schluessel_gilt(adresse: str) -> bool | None:
    """None: Plug nicht gefunden."""
    plugs = await plug_test.suche(15)
    if adresse not in plugs:
        return None
    k = await plug_test.hole_schluessel(adresse)
    plug = SwitchbotRelaySwitch(plugs[adresse][0], model=SwitchbotModel.PLUG_MINI_EU, **k)
    try:
        await asyncio.wait_for(pruefe_firmware(plug), 40)
        return True
    except Exception:
        return False
    finally:
        await plug._execute_forced_disconnect()


def lege_schluessel_ab(adresse: str) -> None:
    """Verschiebt den ungueltigen Schluessel und vergisst die selbst vergebene ID."""
    datei = plug_test.SCHLUESSELDATEI
    alle = json.loads(datei.read_text("utf-8")) if datei.exists() else {}
    if adresse in alle:
        alt = json.loads(ALTE_SCHLUESSEL.read_text("utf-8")) if ALTE_SCHLUESSEL.exists() else {}
        alt[adresse] = alle.pop(adresse)
        ALTE_SCHLUESSEL.write_text(json.dumps(alt, indent=2), "utf-8")
        datei.write_text(json.dumps(alle, indent=2), "utf-8")
    ids = json.loads(IDS.read_text("utf-8")) if IDS.exists() else {}
    if ids.pop(adresse.replace(":", ""), None):
        IDS.write_text(json.dumps(ids, indent=2), "utf-8")


def ruecksetzen(adresse: str, funk=None, gilt=None, pause: float = 8) -> None:
    if not asyncio.run((funk or bluetooth)("ruecksetzen", adresse, b"", "")):
        return
    print("Pruefe, ob der alte Schluessel noch gilt ...")
    time.sleep(pause)
    ergebnis = asyncio.run((gilt or alter_schluessel_gilt)(adresse))
    if ergebnis:
        raise Fehler("Der Plug nimmt den alten Schluessel noch an, er wurde nicht zurueckgesetzt.")
    if ergebnis is None:
        raise Fehler("Der Plug ist nicht zu finden, das Ergebnis ist offen. Der alte Schluessel bleibt gespeichert.")
    lege_schluessel_ab(adresse)
    print("Der alte Schluessel gilt nicht mehr, der Plug ist zurueckgesetzt.")
    print("\nSo geht es weiter:")
    print("  1. Plug innerhalb von 10 Minuten in der SwitchBot-App neu hinzufuegen, dann App schliessen")
    print("  2. start.cmd (holt den neuen Schluessel, Speichern mit j)")
    print("  3. einrichten.cmd")


def baue_fuellung(groesse: int) -> bytes:
    """Leerzeilen, danach ein kleines gueltiges Zertifikat und ein Nullbyte."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "a")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2037, 1, 1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM) + bytes(1)
    laenge = (groesse - 1) // 192 * 192
    if len(pem) + 16 > laenge:
        raise Fehler("Reparatur: Speichergroesse ist zu klein")
    return pem.rjust(laenge, b"\n")


async def halte_speicher(plug, groesse: int) -> None:
    """Beginnt eine CA-Uebertragung und beendet sie absichtlich nicht.

    Firmware 0.8 gibt den Speicher des CA-Zertifikats beim Start frei, wenn der Eintrag
    'lg-connserv' fehlt, liest ihn spaeter aber trotzdem. Eine offene Uebertragung belegt
    genau so einen Speicherbereich, der Plug kopiert je 192 Byte hinein. Dauerhaft gespeichert
    wird erst am Ende der Uebertragung, das hier nie kommt: Das echte CA bleibt unveraendert.
    """
    daten = baue_fuellung(groesse)
    if not len(daten) < groesse <= 1536:
        raise Fehler("Reparatur: ungueltige Speichergroesse")
    # Pruefsumme 0 passt nie, auch deshalb kann nichts davon gespeichert werden.
    await sende(plug, "570f96ff" + groesse.to_bytes(2, "little").hex() + "00000000", "Speicher-Kopf")
    await schreibe_bloecke(plug, "570f96", daten, "Speicher")


def baue_verbindungsart(wert: int) -> bytes:
    """MQTT-Nachricht 0x32: Verbindungsart, danach drei leere Felder, die der Plug nicht uebernimmt."""
    if wert not in (0, 2):  # 1 waere ein SwitchBot AI Hub
        raise PermissionError("Verbindungsart nicht erlaubt")
    rest = bytes((0, 0, 0x32)) + f"{wert:02x}000000".encode()
    return f"CMD FF0211{len(rest):03x} ".encode() + rest


def trage_verbindungsart_ein(plug: MqttPlug) -> None:
    # Der Plug speichert nur bei Aenderung. Im Speicher steht 0, deshalb erst 2, dann 0.
    for wert in (2, 2, 0, 0):
        plug.c.publish(plug.thema, baue_verbindungsart(wert), qos=0, retain=False)
        time.sleep(1)
    plug.frage_ab()


def pruefe_neustart(plug: MqttPlug, sekunden: float) -> None:
    print("\nZiehe den Plug jetzt 10 Sekunden aus der Steckdose und stecke ihn wieder ein.")
    war_weg = False
    ende = time.monotonic() + sekunden
    while time.monotonic() < ende:
        try:
            plug.ist_ein()
            if war_weg:
                print("Nach dem Neustart wieder verbunden. Die Reparatur haelt.")
                return
            time.sleep(1)
        except Fehler:
            if not war_weg:
                print("Plug ist weg, warte auf seine Rueckkehr ...")
            war_weg = True
    if war_weg:
        raise Fehler("Der Plug kam nach dem Neustart nicht zurueck. Bitte das Ergebnis melden.")
    raise Fehler("Kein Neustart erkannt. Der Plug ist verbunden, der Neustart aber noch ungeprueft.")


def repariere(adresse: str, passwort: str, frage=input, funk=None, warten_http: float = 180,
              warten_mqtt: float = 100, warten_neustart: float = 300) -> None:
    print("\nDer Plug wird nicht zurueckgesetzt. Schluessel, WLAN und CA-Zertifikat bleiben.")
    print(f"Es gibt bis zu {len(PROBEN)} Versuche, zusammen etwa 15 Minuten. Plug eingesteckt lassen.")
    if frage("Reparatur starten? Dafuer JA eintippen: ").strip() != "JA":
        print("Nichts geaendert.")
        return
    for nr, groesse in enumerate(PROBEN, 1):
        print(f"\n--- Versuch {nr} von {len(PROBEN)} ---")

        async def ueber_funk(_aktion, adr, ca, pw, server):
            return await (funk or bluetooth)("reparieren", adr, ca, pw, server, groesse)

        try:
            registrierung(adresse, passwort, warten_http, warten_mqtt, ueber_funk)
            break
        except KeinMqtt:
            print("Dieser Versuch hat nicht geholfen.")
    else:
        raise Fehler("Kein Versuch hat geholfen. Am gespeicherten CA-Zertifikat wurde nichts geaendert.")
    with MqttPlug(passwort, adresse, finde_id(adresse.replace(":", ""))) as plug:
        trage_verbindungsart_ein(plug)
        print("Fehlenden Eintrag gesendet.")
        pruefe_neustart(plug, warten_neustart)


async def bluetooth(aktion: str, adresse: str, ca: bytes, passwort: str, server=None, groesse: int = 0) -> bool:
    plugs = await plug_test.suche(15)
    if adresse not in plugs:
        raise Fehler(f"{adresse} nicht gefunden. SwitchBot-App schliessen und naeher herangehen.")
    k = await plug_test.hole_schluessel(adresse)
    plug = SwitchbotRelaySwitch(plugs[adresse][0], model=SwitchbotModel.PLUG_MINI_EU, **k)
    try:
        if aktion == "status":
            return await plug_test.pruefe(plug)
        if aktion == "zurueck":
            if input(f"{adresse} zuruecksetzen? Dafuer JA eintippen: ").strip() != "JA":
                print("Nichts geaendert.")
                return False
            await setze_zurueck(plug)
            return True
        if aktion == "ruecksetzen":
            return await werksreset(plug)
        if aktion == "registrieren":
            return await registriere(plug, server)
        if aktion == "reparieren":
            await pruefe_firmware(plug)
            await mit_wiederholung("Speicher belegen", lambda: halte_speicher(plug, groesse))
            return await registriere(plug, server, lambda _: "JA")
        return await richte_ein(plug, ca, passwort.encode())
    finally:
        await plug._execute_forced_disconnect()


def waehle_adresse(aktion: str) -> str:
    """Fragt immer nach, auch bei nur einem Fund: Es koennte der falsche Plug sein."""
    if aktion in UEBER_MQTT:  # braucht kein Bluetooth, deshalb die bekannten Plugs anbieten
        datei = plug_test.SCHLUESSELDATEI
        bekannt = sorted(json.loads(datei.read_text("utf-8"))) if datei.exists() else []
        if not bekannt:
            raise Fehler("Noch kein Plug bekannt. Erst start.cmd ausfuehren oder --adresse angeben.")
        print("\nWelchen Plug?")
        for nr, adresse in enumerate(bekannt, 1):
            print(f"  {nr} = {adresse}")
        while (wahl := input("Auswahl: ").strip()) not in [str(n) for n in range(1, len(bekannt) + 1)]:
            print(f"Bitte 1 bis {len(bekannt)} eingeben.")
        adresse = bekannt[int(wahl) - 1]
    else:
        plugs = asyncio.run(plug_test.suche(12))
        if not plugs:
            raise Fehler("Kein Plug gefunden. SwitchBot-App schliessen und naeher herangehen.")
        adresse = next(iter(plug_test.waehle(plugs, alle=False)))
    print(f"Ausgewaehlt: {adresse}")
    return adresse


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("aktion", choices=["einrichten", "registrieren", "reparieren", "zurueck", "ruecksetzen", "status", "mitlesen", "ein", "aus", "abfragen"])
    p.add_argument("--adresse", help="Bluetooth-MAC, ohne Angabe fragt das Programm")
    p.add_argument("--minuten", type=float, default=15, help="Dauer fuer mitlesen und abfragen --alle")
    p.add_argument("--id", help="SwitchBot-ID fuer ein, aus, abfragen (sonst aus dem Mitschnitt)")
    p.add_argument("--alle", type=float, default=0, help="abfragen alle x Sekunden wiederholen, mindestens 5")
    a = p.parse_args()
    if a.adresse and not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", a.adresse):
        p.error("--adresse muss so aussehen: AA:BB:CC:DD:EE:FF")
    if a.id and not re.fullmatch(r"[\w.:-]+", a.id):
        p.error("--id enthaelt unerlaubte Zeichen")
    if a.alle and a.alle < 5:
        p.error("--alle muss mindestens 5 sein")
    if a.aktion not in OHNE_SERVER:
        pruefe_konfig()
    if not a.adresse and a.aktion not in OHNE_AUSWAHL:
        a.adresse = waehle_adresse(a.aktion)
    if a.aktion in UEBER_MQTT:
        lies_ca()
        geraete_id = a.id or finde_id(a.adresse.replace(":", ""))
        ueber_mqtt(a.aktion, frage_passwort(), a.adresse.upper(), geraete_id, a.alle, a.minuten)
        return 0
    if a.aktion == "ruecksetzen":
        ruecksetzen(a.adresse.upper())
        return 0
    ca, passwort = b"", ""
    if a.aktion in ("einrichten", "registrieren", "reparieren", "mitlesen"):
        ca = lies_ca()
        passwort = frage_passwort()
        pruefe_mqtt(passwort)
    if a.aktion == "mitlesen":
        lies_mit(passwort, a.minuten)
        return 0
    if a.aktion == "registrieren":
        registrierung(a.adresse.upper(), passwort)
        return 0
    if a.aktion == "reparieren":
        repariere(a.adresse.upper(), passwort)
        return 0
    ok = asyncio.run(bluetooth(a.aktion, a.adresse.upper(), ca, passwort))
    if ok and a.aktion == "einrichten":
        print("\nZiehe den Plug jetzt 10 Sekunden aus der Steckdose und stecke ihn wieder ein.")
        lies_mit(passwort, a.minuten)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAbgebrochen.")
    except (Fehler, PermissionError, OSError) as e:
        sys.exit(f"\nFEHLER: {e}")
