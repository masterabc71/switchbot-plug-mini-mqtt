"""Switches a SwitchBot Plug Mini (EU) to your own MQTT server.

  einrichten   set up: transfer and verify the server data, switch over after confirmation
  registrieren register: one-time MQTT registration by this PC instead of SwitchBot
  reparieren   repair: experiment, did not help in testing, see README
  zurueck      revert: delete the server data. The whole setup including the app is needed again
  ruecksetzen  factory reset, the plug must then be added to the SwitchBot app again
  status       read only
  mitlesen     listen: show the MQTT messages of the plugs
  ein, aus     on, off: switch the plug via MQTT
  abfragen     query: read switch state and measurements via MQTT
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
KONFIG = ORDNER / "config.json"  # template: config.example.json
_k = json.loads(KONFIG.read_text("utf-8")) if KONFIG.exists() else {}
CA_DATEI = ORDNER / _k.get("ca_datei", "ca.crt")
CA_MAX = 1536  # firmware limit
MITSCHNITT = ORDNER / "mqtt_mitschnitt.txt"
IDS = ORDNER / "plug_ids.json"  # IDs assigned by this program, not secret
ALTE_SCHLUESSEL = ORDNER / "schluessel_alt.json"  # invalid after 'ruecksetzen'
REG_PORT = 18080  # web server on this PC, only during registration
OHNE_AUSWAHL = ("mitlesen",)  # shows the messages of all plugs
UEBER_MQTT = ("ein", "aus", "abfragen")
HOST, PORT, BENUTZER = _k.get("host", ""), _k.get("port", 8883), _k.get("benutzer", "")
OHNE_SERVER = ("ruecksetzen", "zurueck", "status")  # do not need config.json
# Memory sizes for 'reparieren'. None is a multiple of 192, see halte_speicher.
PROBEN = (671, 1535, 1100, 577)
FIRMWARE = 0.8  # tested version, other versions only trigger a notice
_gemeldet = set()  # show the firmware notice only once per version
THEMEN = [("$aws/rules/#", 0), ("switchlink/#", 0)]
BLOCK = 12  # larger blocks could overflow the buffer in the plug

# The program may only send these commands via Bluetooth. Switching and updates are not included.
ERLAUBT = (
    r"570f7181", r"570f0cff", r"570f97", r"570f99(ff|0[0-9a-f])",
    r"570f9b0[0-9a-f]", r"570f9d0[0-9a-f]",
    r"570f96ff[0-9a-f]{12}", r"570f96(?!ff)[0-9a-f]{2}([0-9a-f]{2}){1,12}",
    r"570f98ff[0-9a-f]{6}", r"570f98(?!ff)[0-9a-f]{2}([0-9a-f]{2}){1,12}",
    r"570f9[ac][0-9a-f]{4}([0-9a-f]{2}){1,12}",
    r"570f0c20", r"570f9440",
    # Registration: write/read address, write/read token, start
    r"570f140000[0-9a-f]{4}([0-9a-f]{2}){9}", r"570f140[1-9]([0-9a-f]{2}){12}", r"570f150[0-9]",
    r"570f16200[0-2]([0-9a-f]{2}){1,12}", r"570f170[0-2]", r"570f18",
)

# The program may only send these commands via MQTT.
MQTT_ERLAUBT = (r"570f70010[01]00", r"570f7181", r"570f710600[0-9a-f]{16}")


class PlugError(Exception):
    pass


class NoMqttAnswer(PlugError):
    """Certificate fetched, but no answer via MQTT."""


async def sende(plug, befehl: str, zweck: str) -> bytes:
    """Sends an allowed command. Error messages never contain the payload."""
    if not any(re.fullmatch(m, befehl) for m in ERLAUBT):
        raise PermissionError(f"Command not allowed ({zweck})")
    d = bytes(await plug._send_command(befehl) or b"")
    if not d or d[0] != 1:
        raise PlugError(f"{zweck}: plug answered {d[:1].hex() or 'nothing'}")
    return d


def bloecke(daten: bytes) -> list[bytes]:
    return [daten[i:i + BLOCK] for i in range(0, len(daten), BLOCK)]


async def schreibe_bloecke(plug, kopf: str, daten: bytes, zweck: str) -> None:
    for nr, block in enumerate(bloecke(daten)):
        d = await sende(plug, f"{kopf}{nr:02x}{block.hex()}", zweck)
        if len(d) > 1 and d[1] == 2:
            raise PlugError(f"{zweck}: wrong order at packet {nr}")


async def lies_text(plug, code: str, laenge: int, zweck: str) -> bytes:
    """Reads back address (99), user (9b) or password (9d)."""
    teile = b""
    for nr in range((laenge + BLOCK - 1) // BLOCK):
        d = await sende(plug, f"570f{code}{nr:02x}", zweck)
        if len(d) < 3 or d[1] != laenge or d[2] != nr:
            raise PlugError(f"{zweck}: wrong length or packet number")
        teile += d[3:3 + min(BLOCK, laenge - nr * BLOCK)]
    return teile


async def setze_ca(plug, ca: bytes) -> None:
    summe = sum(ca)
    await sende(plug, "570f96ff" + len(ca).to_bytes(2, "little").hex()
                + summe.to_bytes(4, "little").hex(), "CA header")
    await schreibe_bloecke(plug, "570f96", ca, "CA")
    d = await sende(plug, "570f97", "Verify CA")
    if len(d) < 6 or d[1] != 1 or int.from_bytes(d[2:6], "little") != summe:
        raise PlugError("CA: checksum in the plug does not match")


async def setze_adresse(plug, host: bytes, port: int) -> None:
    await sende(plug, f"570f98ff{len(host):02x}" + port.to_bytes(2, "little").hex(), "Address header")
    await schreibe_bloecke(plug, "570f98", host, "Address")
    d = await sende(plug, "570f99ff", "Verify address")
    if len(d) < 4 or d[1] != len(host) or int.from_bytes(d[2:4], "little") != port:
        raise PlugError("Address: length or port in the plug does not match")
    if await lies_text(plug, "99", len(host), "Verify address") != host:
        raise PlugError("Address: text in the plug does not match")


async def setze_text(plug, schreib: str, lese: str, wert: bytes, zweck: str) -> None:
    await schreibe_bloecke(plug, f"570f{schreib}{len(wert):02x}", wert, zweck)
    if await lies_text(plug, lese, len(wert), f"Verify {zweck}") != wert:
        raise PlugError(f"{zweck}: value in the plug does not match")


async def mit_wiederholung(zweck: str, aufgabe) -> None:
    for versuch in (1, 2, 3):
        try:
            await aufgabe()
            print(f"  {zweck}: transferred and verified")
            return
        except PermissionError:
            raise
        except Exception as e:
            if versuch == 3:
                raise
            print(f"  {zweck}: attempt {versuch} failed ({type(e).__name__}: {e}), retrying ...")
            await asyncio.sleep(1)


async def lies_modus(plug) -> int:
    d = await sende(plug, "570f0cff", "Read mode")
    if len(d) < 2:
        raise PlugError("Mode: answer too short")
    return d[1]


async def pruefe_firmware(plug) -> None:
    d = await sende(plug, "570f7181", "Basic data")
    if len(d) < 17:
        raise PlugError("Basic data: answer too short")
    version = d[16] / 10
    if version != FIRMWARE and version not in _gemeldet:
        _gemeldet.add(version)
        print(f"NOTICE: The plug has firmware {version}. Only {FIRMWARE} has been tested, "
              "use other versions at your own risk.")


async def richte_ein(plug, ca: bytes, passwort: bytes, frage=input) -> bool:
    await pruefe_firmware(plug)
    modus = await lies_modus(plug)
    if modus not in (0x00, 0x20):
        raise PlugError(f"Unexpected initial mode 0x{modus:02x}, aborting")
    if modus == 0x20:
        raise PlugError("The plug already uses your own server. To change it, run 'zurueck' first.")
    host = HOST.encode()
    print("Transferring server data (not switching over yet) ...")
    await mit_wiederholung("CA certificate", lambda: setze_ca(plug, ca))
    await mit_wiederholung("Address and port", lambda: setze_adresse(plug, host, PORT))
    await mit_wiederholung("User", lambda: setze_text(plug, "9a", "9b", BENUTZER.encode(), "User"))
    await mit_wiederholung("Password", lambda: setze_text(plug, "9c", "9d", passwort, "Password"))

    print("\nNext step: switching over. After that, the SwitchBot cloud and remote access by app")
    print("will probably stop working for this plug. 'zurueck' means doing the whole setup again, including the app.")
    antwort = await asyncio.to_thread(frage, "Switch over? Type YES to confirm: ")
    if antwort.strip() != "YES":
        print("Not switched over. The server data stays unused in the plug,")
        print("'einrichten.cmd zurueck' deletes it.")
        return False
    d = bytes(await plug._send_command("570f0c20") or b"")
    if d[:1] != b"\x01":
        raise PlugError(f"Switching over was rejected (answer {d[:1].hex() or 'none'})")
    if await lies_modus(plug) != 0x20:
        raise PlugError("Switching over had no effect")
    print("Switched over: mode 0x20 (own MQTT server).")
    return True


async def setze_zurueck(plug) -> None:
    await sende(plug, "570f9440", "Revert")
    if (m := await lies_modus(plug)) != 0:
        raise PlugError(f"Mode is still 0x{m:02x}")
    print("Reverted: mode 0x00 (SwitchBot default).")
    print("Unplug the plug briefly, then check it in the SwitchBot app.")


def lies_ca() -> bytes:
    if not CA_DATEI.exists():
        raise PlugError(f"CA file is missing: {CA_DATEI}")
    ca = CA_DATEI.read_bytes()
    if len(ca) > CA_MAX:
        raise PlugError(f"CA file is too large: {len(ca)} bytes, the limit is {CA_MAX}")
    try:
        anzahl = len(x509.load_pem_x509_certificates(ca))
    except ValueError as e:
        raise PlugError("CA file is not a valid PEM certificate") from e
    if anzahl != 1 or b"PRIVATE KEY" in ca:
        raise PlugError("CA file must contain exactly one certificate and no key")
    return ca


def pruefe_konfig() -> None:
    if not HOST or not BENUTZER:
        raise PlugError("config.json is missing or incomplete. Template: config.example.json")
    if len(HOST.encode()) > 96 or "/" in HOST or not 1 <= len(BENUTZER.encode()) <= 64:
        raise PlugError("config.json: host must be a plain name or IP (max. 96 bytes), benutzer max. 64 bytes")
    if not isinstance(PORT, int) or not 1 <= PORT <= 65535:
        raise PlugError("config.json: port must be a number from 1 to 65535")


def frage_passwort() -> str:
    p = getpass.getpass(f"MQTT password for '{BENUTZER}' (hidden): ")
    if not 1 <= len(p.encode()) <= 64:
        raise PlugError("The password must be 1 to 64 bytes long")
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
        raise PlugError(f"MQTT login failed: {ergebnis[0] if ergebnis else 'no answer'}")
    print("MQTT login with this password: ok")


def lies_mit(passwort: str, minuten: float) -> int:
    anzahl = 0

    def verbunden(c, _u, _f, grund, _p):
        print("Connected, waiting for messages ..." if not grund.is_failure else f"Error: {grund}")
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
    print(f"Listening for {minuten:g} minutes, press Ctrl+C to stop.")
    try:
        time.sleep(minuten * 60)
    except KeyboardInterrupt:
        pass
    finally:
        c.loop_stop()
        c.disconnect()
    print(f"{anzahl} messages" + (", saved to mqtt_mitschnitt.txt" if anzahl else ""))
    return anzahl


def baue_nachricht(mac: str, nr: int, befehl: str) -> str:
    """Layout per firmware 0.8: header, length, sequence number, MAC, command length, command."""
    if not any(re.fullmatch(m, befehl) for m in MQTT_ERLAUBT):
        raise PermissionError("MQTT command not allowed")
    rest = f"{nr & 0xff:02x}{mac}{len(befehl):02x}{befehl}"
    return f"BCD FF0100{len(rest):03x} {rest}"


def lies_antwort(text: str, mac: str, nr: int) -> bytes | None:
    """Returns the answer bytes, or None if the message does not belong to the request."""
    m = re.fullmatch(r"BCD .{9} ([0-9a-f]{2})([0-9a-f]{12})((?:[0-9a-f]{2})+)", text.strip("\0\r\n "), re.I)
    if not m or int(m[1], 16) != nr & 0xff or m[2].lower() != mac.lower():
        return None
    return bytes.fromhex(m[3])


def finde_id(mac: str) -> str:
    """Looks up the SwitchBot ID of the plug in the message log."""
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
    # An ID that looks like another MAC belongs to a different plug
    alle = {i for i in alle if i.upper() == mac.upper() or not re.fullmatch(r"[0-9A-Fa-f]{12}", i)}
    for menge in (passend, alle):
        if len(menge) == 1:
            return menge.pop()
    if not alle:
        raise PlugError("No message from this plug yet. Run 'einrichten.cmd mitlesen' first.")
    raise PlugError(f"Several IDs in the message log: {', '.join(sorted(alle))}. Please choose one with --id.")


class MqttPlug:
    """Sends commands to a plug via your own MQTT server."""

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
            "Subscription rejected" if codes[0].is_failure else "")
        self.c.on_message = lambda _c, _u, m: self.eingang.put(m.payload.decode("ascii", "replace"))

    def __enter__(self):
        self.c.connect(HOST, PORT, 30)
        self.c.loop_start()
        try:
            fehler = self.bereit.get(timeout=10)
        except queue.Empty:
            fehler = "no answer from the server"
        if fehler:
            self.__exit__()
            raise PlugError(f"MQTT: {fehler}")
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
                raise PlugError(f"{zweck}: plug answered {d[:1].hex()}")
            return d
        raise PlugError(f"{zweck}: no answer from the plug")

    def ist_ein(self) -> bool:
        d = self.sende("570f7181", "Switch state")
        if len(d) < 3:
            raise PlugError("Switch state: answer too short")
        return bool(d[2] & 0x80)

    def schalte(self, ein: bool) -> None:
        self.sende(f"570f70010{int(ein)}00", "Switching")
        ende = time.monotonic() + 5
        while self.ist_ein() != ein:
            if time.monotonic() > ende:
                raise PlugError("Command accepted, but the switch state did not change")
            time.sleep(0.5)
        print(f"Plug is now {'ON' if ein else 'OFF'} (confirmed by the plug).")

    def frage_ab(self) -> None:
        ein = self.ist_ein()
        jetzt = int(time.time())
        d = self.sende(f"570f710600{jetzt:08x}{jetzt // 86400 * 86400:08x}", "Measurements")
        if len(d) < 15:
            raise PlugError("Measurements: answer too short")
        m = plug_test.werte_messung_aus(d)
        print(f"{time.strftime('%H:%M:%S')}  {'ON' if ein else 'OFF'}  {m['leistung_w']:.1f} W  "
              f"{m['spannung_v']:.1f} V  {m['strom_a']:.3f} A  today {m['heute_kwh']:.3f} kWh")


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
            except PlugError as e:
                if not alle:
                    raise
                print(f"{time.strftime('%H:%M:%S')}  {e}")
            if not alle or time.monotonic() + alle > ende:
                return
            time.sleep(alle)


def baue_registrierung(geraete_id: str) -> bytes:
    """Answer in the layout firmware 0.8 expects. Order and lengths matter:
    the plug searches for fixed text fragments and does not check buffer limits itself."""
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
            raise PlugError(f"Registration: {feld} is too long for the plug")
    antwort = json.dumps({"resultCode": 200, "data": {**felder, "port": PORT}}, separators=(",", ":")).encode()
    if len(antwort) > 2000:
        raise PlugError("Registration: answer is too large for the plug")
    return antwort


class RegServer:
    """Small web server that answers exactly one plug with the correct token."""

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
    """Address of this PC in the network of the MQTT server."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((HOST, PORT))
        return s.getsockname()[0]


async def setze_reg_adresse(plug, url: str) -> None:
    # Packet 0 carries 9 characters, all others 12. From packet 1 on, the plug copies more
    # than was sent, so the address must always be followed by at least one null byte.
    daten = url.encode()
    laenge = len(daten)
    daten += bytes(1)
    daten += bytes(-(len(daten) - 9) % 12)
    teile = [daten[:9]] + [daten[i:i + 12] for i in range(9, len(daten), 12)]
    if laenge < 10 or len(teile) > 10:
        raise PlugError("Registration: address has an unsuitable length")
    for nr, teil in enumerate(teile):
        kopf = "0000" + laenge.to_bytes(2, "big").hex() if nr == 0 else f"{nr:02x}"
        await sende(plug, f"570f14{kopf}{teil.hex()}", "Registration address")
    for i in range(0, laenge, 12):
        d = await sende(plug, f"570f15{i // 12:02x}", "Verify registration address")
        soll = (url.encode() + bytes(1))[i:i + 12]
        if d[1:1 + len(soll)].ljust(len(soll), bytes(1)) != soll:
            raise PlugError("Registration address: text in the plug does not match")


async def setze_reg_kennwort(plug, kennwort: str) -> None:
    daten = kennwort.encode()
    for nr, teil in enumerate(bloecke(daten)):
        await sende(plug, f"570f16{len(daten):02x}{nr:02x}{teil.hex()}", "One-time token")
    for nr, teil in enumerate(bloecke(daten)):
        d = await sende(plug, f"570f17{nr:02x}", "Verify one-time token")
        if d[1:1 + len(teil)] != teil:
            raise PlugError("One-time token: value in the plug does not match")


async def registriere(plug, server: RegServer, frage=input) -> bool:
    await pruefe_firmware(plug)
    if await lies_modus(plug) != 0x20:
        raise PlugError("The plug has not been switched to your own server. Run 'einrichten' first.")
    print("\nThe plug will now fetch its certificate and ID once from this PC, not from SwitchBot.")
    print("An existing SwitchBot registration will be replaced.")
    antwort = await asyncio.to_thread(frage, "Register? Type YES to confirm: ")
    if antwort.strip() != "YES":
        print("Nothing changed.")
        return False
    await mit_wiederholung("Registration address", lambda: setze_reg_adresse(plug, server.url))
    await mit_wiederholung("One-time token", lambda: setze_reg_kennwort(plug, server.kennwort))
    await sende(plug, "570f18", "Start registration")
    print("Registration started.")
    return True


def merke_id(mac: str, geraete_id: str) -> None:
    ids = json.loads(IDS.read_text(encoding="utf-8")) if IDS.exists() else {}
    ids[mac.upper()] = geraete_id
    IDS.write_text(json.dumps(ids, indent=2), encoding="utf-8")


def warte_auf_plug(passwort: str, adresse: str, geraete_id: str, sekunden: float) -> None:
    print("Waiting for the plug to answer via MQTT ...")
    ende = time.monotonic() + sekunden
    with MqttPlug(passwort, adresse, geraete_id) as plug:
        while True:
            try:
                plug.frage_ab()
                print("The plug is connected to your MQTT server.")
                return
            except PlugError:
                if time.monotonic() > ende:
                    raise NoMqttAnswer("Certificate fetched, but the plug does not answer via MQTT. "
                                 "Please look for the plug's address in the Mosquitto log.") from None


def registrierung(adresse: str, passwort: str, warten_http: float = 180, warten_mqtt: float = 120,
                  funk=None) -> None:
    mac = adresse.replace(":", "")
    geraete_id = f"plug-{mac.lower()}"
    with RegServer(eigene_ip(), mac, geraete_id) as server:
        print(f"Web server on this PC: {server.url}")
        print("If Windows asks: allow access on private networks.")
        if not asyncio.run((funk or bluetooth)("registrieren", adresse, b"", "", server)):
            return
        print("Waiting for the plug to fetch the certificate ...")
        if not server.abgeholt.wait(warten_http):
            raise PlugError(f"The plug did not contact this PC. Is Windows Firewall blocking port {REG_PORT}?")
        print("The plug has fetched its certificate and ID.")
        merke_id(mac, geraete_id)
        warte_auf_plug(passwort, adresse, geraete_id, warten_mqtt)


WERKSRESET = "57000d04"  # deliberately not in ERLAUBT


async def werksreset(plug, frage=input) -> bool:
    """Deletes Wi-Fi, schedules, server data and key, and creates 'lg-connserv'."""
    await pruefe_firmware(plug)
    print("\nThe plug will be reset to factory settings. Wi-Fi, schedules, server data and the")
    print("Bluetooth key will be deleted. This cannot be undone.")
    print("The plug must then be added to the SwitchBot app again, otherwise this program cannot access it.")
    antwort = await asyncio.to_thread(frage, "Continue? Type RESET to confirm: ")
    if antwort.strip() != "RESET":
        print("Nothing changed.")
        return False
    try:
        d = bytes(await asyncio.wait_for(plug._send_command(WERKSRESET, 0), 30) or b"")
    except Exception as e:  # the plug may drop the connection here
        print(f"  No confirmation ({type(e).__name__}), checking in a moment.")
        return True
    if d and d[0] != 1:
        raise PlugError(f"Factory reset was rejected (answer {d[:1].hex()})")
    print("  Command sent.")
    return True


async def alter_schluessel_gilt(adresse: str) -> bool | None:
    """None: plug not found."""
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
    """Moves the invalid key away and forgets the ID assigned by this program."""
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
    print("Checking whether the old key is still valid ...")
    time.sleep(pause)
    ergebnis = asyncio.run((gilt or alter_schluessel_gilt)(adresse))
    if ergebnis:
        raise PlugError("The plug still accepts the old key, it was not reset.")
    if ergebnis is None:
        raise PlugError("The plug cannot be found, so the result is unknown. The old key stays saved.")
    lege_schluessel_ab(adresse)
    print("The old key is no longer valid, the plug has been reset.")
    print("\nNext steps:")
    print("  1. Add the plug to the SwitchBot app again within 10 minutes, then close the app")
    print("  2. start.cmd (fetches the new key, answer y to save it)")
    print("  3. einrichten.cmd")


def baue_fuellung(groesse: int) -> bytes:
    """Blank lines, followed by a small valid certificate and a null byte."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "a")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2037, 1, 1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM) + bytes(1)
    laenge = (groesse - 1) // 192 * 192
    if len(pem) + 16 > laenge:
        raise PlugError("Repair: memory size is too small")
    return pem.rjust(laenge, b"\n")


async def halte_speicher(plug, groesse: int) -> None:
    """Starts a CA transfer and deliberately does not finish it.

    Firmware 0.8 frees the memory of the CA certificate at startup if the entry
    'lg-connserv' is missing, but still reads it later. An open transfer occupies exactly
    such a memory area, and the plug copies 192 bytes at a time into it. Data is only stored
    permanently at the end of the transfer, which never comes: the real CA stays unchanged.
    """
    daten = baue_fuellung(groesse)
    if not len(daten) < groesse <= 1536:
        raise PlugError("Repair: invalid memory size")
    # Checksum 0 never matches, which is another reason why none of this can be stored.
    await sende(plug, "570f96ff" + groesse.to_bytes(2, "little").hex() + "00000000", "Memory header")
    await schreibe_bloecke(plug, "570f96", daten, "Memory")


def baue_verbindungsart(wert: int) -> bytes:
    """MQTT message 0x32: connection type, then three empty fields that the plug ignores."""
    if wert not in (0, 2):  # 1 would be a SwitchBot AI Hub
        raise PermissionError("Connection type not allowed")
    rest = bytes((0, 0, 0x32)) + f"{wert:02x}000000".encode()
    return f"CMD FF0211{len(rest):03x} ".encode() + rest


def trage_verbindungsart_ein(plug: MqttPlug) -> None:
    # The plug only stores changes. The value in memory is 0, so send 2 first, then 0.
    for wert in (2, 2, 0, 0):
        plug.c.publish(plug.thema, baue_verbindungsart(wert), qos=0, retain=False)
        time.sleep(1)
    plug.frage_ab()


def pruefe_neustart(plug: MqttPlug, sekunden: float) -> None:
    print("\nNow unplug the plug for 10 seconds and plug it back in.")
    war_weg = False
    ende = time.monotonic() + sekunden
    while time.monotonic() < ende:
        try:
            plug.ist_ein()
            if war_weg:
                print("Connected again after the restart. The repair is permanent.")
                return
            time.sleep(1)
        except PlugError:
            if not war_weg:
                print("Plug is offline, waiting for it to come back ...")
            war_weg = True
    if war_weg:
        raise PlugError("The plug did not come back after the restart. Please report this result.")
    raise PlugError("No restart detected. The plug is connected, but the restart is still untested.")


def repariere(adresse: str, passwort: str, frage=input, funk=None, warten_http: float = 180,
              warten_mqtt: float = 100, warten_neustart: float = 300) -> None:
    print("\nThe plug will not be reset. Key, Wi-Fi and CA certificate are kept.")
    print(f"There are up to {len(PROBEN)} attempts, about 15 minutes in total. Keep the plug plugged in.")
    if frage("Start the repair? Type YES to confirm: ").strip() != "YES":
        print("Nothing changed.")
        return
    for nr, groesse in enumerate(PROBEN, 1):
        print(f"\n--- Attempt {nr} of {len(PROBEN)} ---")

        async def ueber_funk(_aktion, adr, ca, pw, server):
            return await (funk or bluetooth)("reparieren", adr, ca, pw, server, groesse)

        try:
            registrierung(adresse, passwort, warten_http, warten_mqtt, ueber_funk)
            break
        except NoMqttAnswer:
            print("This attempt did not help.")
    else:
        raise PlugError("No attempt helped. The stored CA certificate was not changed.")
    with MqttPlug(passwort, adresse, finde_id(adresse.replace(":", ""))) as plug:
        trage_verbindungsart_ein(plug)
        print("Missing entry sent.")
        pruefe_neustart(plug, warten_neustart)


async def bluetooth(aktion: str, adresse: str, ca: bytes, passwort: str, server=None, groesse: int = 0) -> bool:
    plugs = await plug_test.suche(15)
    if adresse not in plugs:
        raise PlugError(f"{adresse} not found. Close the SwitchBot app and move closer.")
    k = await plug_test.hole_schluessel(adresse)
    plug = SwitchbotRelaySwitch(plugs[adresse][0], model=SwitchbotModel.PLUG_MINI_EU, **k)
    try:
        if aktion == "status":
            return await plug_test.pruefe(plug)
        if aktion == "zurueck":
            if input(f"Revert {adresse}? Type YES to confirm: ").strip() != "YES":
                print("Nothing changed.")
                return False
            await setze_zurueck(plug)
            return True
        if aktion == "ruecksetzen":
            return await werksreset(plug)
        if aktion == "registrieren":
            return await registriere(plug, server)
        if aktion == "reparieren":
            await pruefe_firmware(plug)
            await mit_wiederholung("Occupy memory", lambda: halte_speicher(plug, groesse))
            return await registriere(plug, server, lambda _: "YES")
        return await richte_ein(plug, ca, passwort.encode())
    finally:
        await plug._execute_forced_disconnect()


def waehle_adresse(aktion: str) -> str:
    """Always asks, even if only one plug was found: it could be the wrong one."""
    if aktion in UEBER_MQTT:  # needs no Bluetooth, so offer the known plugs
        datei = plug_test.SCHLUESSELDATEI
        bekannt = sorted(json.loads(datei.read_text("utf-8"))) if datei.exists() else []
        if not bekannt:
            raise PlugError("No known plug yet. Run start.cmd first or use --adresse.")
        print("\nWhich plug?")
        for nr, adresse in enumerate(bekannt, 1):
            print(f"  {nr} = {adresse}")
        while (wahl := input("Selection: ").strip()) not in [str(n) for n in range(1, len(bekannt) + 1)]:
            print(f"Please enter 1 to {len(bekannt)}.")
        adresse = bekannt[int(wahl) - 1]
    else:
        plugs = asyncio.run(plug_test.suche(12))
        if not plugs:
            raise PlugError("No plug found. Close the SwitchBot app and move closer.")
        adresse = next(iter(plug_test.waehle(plugs, alle=False)))
    print(f"Selected: {adresse}")
    return adresse


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("aktion", choices=["einrichten", "registrieren", "reparieren", "zurueck", "ruecksetzen", "status", "mitlesen", "ein", "aus", "abfragen"])
    p.add_argument("--adresse", help="Bluetooth MAC, the program asks if omitted")
    p.add_argument("--minuten", type=float, default=15, help="duration in minutes for mitlesen and abfragen --alle")
    p.add_argument("--id", help="SwitchBot ID for ein, aus, abfragen (default: from the message log)")
    p.add_argument("--alle", type=float, default=0, help="repeat abfragen every x seconds, at least 5")
    a = p.parse_args()
    if a.adresse and not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", a.adresse):
        p.error("--adresse must look like this: AA:BB:CC:DD:EE:FF")
    if a.id and not re.fullmatch(r"[\w.:-]+", a.id):
        p.error("--id contains invalid characters")
    if a.alle and a.alle < 5:
        p.error("--alle must be at least 5")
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
        print("\nNow unplug the plug for 10 seconds and plug it back in.")
        lies_mit(passwort, a.minuten)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAborted.")
    except (PlugError, PermissionError, OSError) as e:
        sys.exit(f"\nERROR: {e}")
