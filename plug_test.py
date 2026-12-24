"""Liest Modus und Verbrauch eines SwitchBot Plug Mini (EU) per Bluetooth aus.

Das Programm sendet ausschliesslich die Lesebefehle aus NUR_LESEN.
Es schaltet nichts und aendert keine Einstellung am Plug.
"""
import argparse
import asyncio
import getpass
import json
import re
import sys
import time
from pathlib import Path

import aiohttp
from bleak import BleakScanner
from switchbot import SwitchbotModel
from switchbot.devices.relay_switch import SwitchbotRelaySwitch

ORDNER = Path(__file__).resolve().parent
SCHLUESSELDATEI = ORDNER / "schluessel.json"
ERGEBNISDATEI = ORDNER / "ergebnis.txt"
HERSTELLER_ID = 2409
MODELLKENNUNGEN = (0x3F, 0x1F)  # "?" = Plug Mini (EU), 0x1F = derselbe im Anmeldemodus

NUR_LESEN = (
    r"570f7181",                       # Grunddaten (Schaltzustand, Firmware)
    r"570f710600[0-9a-f]{16}",         # Messwerte
    r"570f0cff",                       # Verbindungsmodus
    r"570f97",                         # Ist ein eigenes CA-Zertifikat hinterlegt?
    r"570f99ff",                       # Laenge der Serveradresse und Port
)
MODI = {0x20: "eigener MQTT-Server"}

zeilen: list[str] = []


def melde(text: str = "") -> None:
    print(text)
    zeilen.append(text)


async def lies(plug: SwitchbotRelaySwitch, befehl: str) -> bytes:
    """Sendet einen Befehl, aber nur, wenn er auf der Positivliste steht."""
    if not any(re.fullmatch(muster, befehl) for muster in NUR_LESEN):
        raise PermissionError(f"Kein erlaubter Lesebefehl: {befehl}")
    return bytes(await plug._send_command(befehl) or b"")


def werte_messung_aus(d: bytes) -> dict[str, float]:
    return {
        "heute_kwh": int.from_bytes(d[1:4], "big") / 60000,
        "gestern_kwh": int.from_bytes(d[4:7], "big") / 60000,
        "spannung_v": int.from_bytes(d[9:11], "big") / 10,
        "strom_a": int.from_bytes(d[11:13], "big") / 1000,
        "leistung_w": int.from_bytes(d[13:15], "big") / 10,
    }


async def suche(sekunden: float) -> dict:
    print(f"Suche {sekunden:.0f} Sekunden nach Plugs ...")
    funde = await BleakScanner.discover(timeout=sekunden, return_adv=True)
    return {
        adresse.upper(): (geraet, werbung.rssi)
        for adresse, (geraet, werbung) in funde.items()
        if HERSTELLER_ID in werbung.manufacturer_data
        and any(d[:1] and d[0] in MODELLKENNUNGEN for d in werbung.service_data.values())
    }


async def hole_schluessel(adresse: str) -> dict:
    alle = json.loads(SCHLUESSELDATEI.read_text("utf-8")) if SCHLUESSELDATEI.exists() else {}
    if adresse in alle:
        print("Verwende den gespeicherten Schluessel.")
        return alle[adresse]

    print(f"\nFuer {adresse} wird einmalig der Geraeteschluessel gebraucht.")
    print("  1 = mit SwitchBot-Konto anmelden (E-Mail und Passwort)")
    print("  2 = Schluessel von Hand eingeben")
    if input("Auswahl [1]: ").strip() == "2":
        k = {
            "key_id": input("Key-ID (2 Zeichen): ").strip(),
            "encryption_key": getpass.getpass("Schluessel (32 Zeichen, unsichtbar): ").strip(),
        }
    else:
        name = input("SwitchBot-E-Mail: ").strip()
        passwort = getpass.getpass("SwitchBot-Passwort (unsichtbar): ")
        async with aiohttp.ClientSession() as sitzung:
            k = await SwitchbotRelaySwitch.async_retrieve_encryption_key(
                sitzung, adresse, name, passwort
            )
    if not re.fullmatch(r"[0-9a-fA-F]{2}", k["key_id"]) or not re.fullmatch(
        r"[0-9a-fA-F]{32}", k["encryption_key"]
    ):
        raise ValueError("Key-ID oder Schluessel hat ein falsches Format.")
    if input("Schluessel im Klartext in schluessel.json speichern? [j/N]: ").strip().lower() == "j":
        alle[adresse] = k
        SCHLUESSELDATEI.write_text(json.dumps(alle, indent=2), "utf-8")
    return k


async def pruefe(plug: SwitchbotRelaySwitch) -> bool:
    d = await lies(plug, "570f7181")
    if len(d) < 17 or d[0] != 1:
        melde(f"  FEHLER: unerwartete Antwort auf Grunddaten: {d.hex() or 'leer'}")
        melde("  Moegliche Ursache: falscher Schluessel oder zu schwacher Empfang.")
        return False
    melde(f"  Firmware:        {d[16] / 10:.1f}")
    melde(f"  Eingeschaltet:   {'ja' if d[2] & 0x80 else 'nein'}")

    jetzt = int(time.time())
    d = await lies(plug, f"570f710600{jetzt:08x}{jetzt // 86400 * 86400:08x}")
    if len(d) >= 15 and d[0] == 1:
        m = werte_messung_aus(d)
        melde(f"  Leistung:        {m['leistung_w']:.1f} W")
        melde(f"  Spannung:        {m['spannung_v']:.1f} V")
        melde(f"  Strom:           {m['strom_a']:.3f} A")
        melde(f"  Verbrauch heute: {m['heute_kwh']:.3f} kWh (gestern {m['gestern_kwh']:.3f} kWh)")
    else:
        melde(f"  Messwerte: unerwartete Antwort {d.hex() or 'leer'}")

    d = await lies(plug, "570f0cff")
    if len(d) >= 2 and d[0] == 1:
        melde(f"  Modus:           0x{d[1]:02x} ({MODI.get(d[1], 'SwitchBot-Standard')})")
        melde("  -> Der Plug versteht den Modus-Befehl.")
    else:
        melde(f"  Modus: nicht unterstuetzt, Antwort {d.hex() or 'leer'}")

    d = await lies(plug, "570f97")
    if len(d) >= 2 and d[0] == 1:
        melde(f"  Eigenes CA-Zertifikat: {'hinterlegt' if d[1] == 1 else 'keins'}")
    else:
        melde(f"  CA-Zertifikat: nicht unterstuetzt, Antwort {d.hex() or 'leer'}")

    d = await lies(plug, "570f99ff")
    if len(d) >= 4 and d[0] == 1:
        port = d[2] | d[3] << 8
        melde(f"  Eigener Server:  {'hinterlegt' if d[1] else 'keiner'} (Port {port})")
        melde("  -> Der Plug versteht die Server-Befehle.")
    else:
        melde(f"  Eigener Server: nicht unterstuetzt, Antwort {d.hex() or 'leer'}")
    return True


def waehle(plugs: dict, alle: bool = True) -> dict:
    """Fragt, welcher Plug bearbeitet werden soll. Der naechste steht oben."""
    liste = sorted(plugs, key=lambda a: plugs[a][1], reverse=True)
    print("\nWelchen Plug bearbeiten?")
    for nr, adresse in enumerate(liste, 1):
        print(f"  {nr} = {adresse} (Signal {plugs[adresse][1]} dBm{', am naechsten' if nr == 1 else ''})")
    if alle:
        print("  a = alle nacheinander")
    while True:
        wahl = input("Auswahl: ").strip().lower()
        if alle and wahl == "a":
            return {a: plugs[a] for a in liste}
        if wahl in [str(n) for n in range(1, len(liste) + 1)]:
            adresse = liste[int(wahl) - 1]
            return {adresse: plugs[adresse]}
        print(f"Bitte 1 bis {len(liste)}{' oder a' if alle else ''} eingeben.")


async def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nur-suchen", action="store_true", help="nur Plugs auflisten")
    p.add_argument("--sekunden", type=float, default=15, help="Suchdauer")
    p.add_argument("--adresse", help="nur diesen Plug bearbeiten, z. B. AA:BB:CC:DD:EE:FF")
    arg = p.parse_args()

    plugs = await suche(arg.sekunden)
    if not plugs:
        print("Kein Plug Mini (EU) gefunden. Naeher herangehen und SwitchBot-App schliessen.")
        return 1
    if arg.nur_suchen or len(plugs) == 1 or arg.adresse:
        for adresse, (_, rssi) in plugs.items():
            print(f"  gefunden: {adresse} (Signal {rssi} dBm)")
    if arg.nur_suchen:
        return 0
    if arg.adresse:
        plugs = {a: v for a, v in plugs.items() if a == arg.adresse.upper()}
        if not plugs:
            print(f"{arg.adresse} ist nicht dabei. Naeher herangehen und SwitchBot-App schliessen.")
            return 1
    elif len(plugs) > 1:
        plugs = waehle(plugs)

    ok = True
    for adresse, (geraet, rssi) in plugs.items():
        plug = None
        try:
            k = await hole_schluessel(adresse)
            melde(f"\nPlug {adresse} (Signal {rssi} dBm)")
            plug = SwitchbotRelaySwitch(
                geraet, model=SwitchbotModel.PLUG_MINI_EU, **k
            )
            ok = await pruefe(plug) and ok
        except Exception as e:  # ein Plug darf den anderen nicht verhindern
            melde(f"  FEHLER bei {adresse}: {type(e).__name__}: {e}")
            ok = False
        finally:
            if plug:
                await plug._execute_forced_disconnect()
    ERGEBNISDATEI.write_text("\n".join(zeilen).strip() + "\n", "utf-8")
    print("\nGespeichert in ergebnis.txt (ohne Schluessel und Passwort).")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAbgebrochen.")
