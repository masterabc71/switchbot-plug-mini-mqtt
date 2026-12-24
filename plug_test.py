"""Reads mode and power consumption of a SwitchBot Plug Mini (EU) via Bluetooth.

The program only sends the read commands listed in NUR_LESEN.
It does not switch anything or change any setting of the plug.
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
MODELLKENNUNGEN = (0x3F, 0x1F)  # "?" = Plug Mini (EU), 0x1F = the same plug in pairing mode

NUR_LESEN = (
    r"570f7181",                       # basic data (switch state, firmware)
    r"570f710600[0-9a-f]{16}",         # measurements
    r"570f0cff",                       # connection mode
    r"570f97",                         # is a custom CA certificate stored?
    r"570f99ff",                       # length of the server address, and port
)
MODI = {0x20: "own MQTT server"}

zeilen: list[str] = []


def melde(text: str = "") -> None:
    print(text)
    zeilen.append(text)


async def lies(plug: SwitchbotRelaySwitch, befehl: str) -> bytes:
    """Sends a command, but only if it is on the allowlist."""
    if not any(re.fullmatch(muster, befehl) for muster in NUR_LESEN):
        raise PermissionError(f"Not an allowed read command: {befehl}")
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
    print(f"Searching for plugs for {sekunden:.0f} seconds ...")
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
        print("Using the saved key.")
        return alle[adresse]

    print(f"\nThe device key for {adresse} is needed once.")
    print("  1 = log in with SwitchBot account (email and password)")
    print("  2 = enter the key manually")
    if input("Selection [1]: ").strip() == "2":
        k = {
            "key_id": input("Key ID (2 characters): ").strip(),
            "encryption_key": getpass.getpass("Key (32 characters, hidden): ").strip(),
        }
    else:
        name = input("SwitchBot email: ").strip()
        passwort = getpass.getpass("SwitchBot password (hidden): ")
        async with aiohttp.ClientSession() as sitzung:
            k = await SwitchbotRelaySwitch.async_retrieve_encryption_key(
                sitzung, adresse, name, passwort
            )
    if not re.fullmatch(r"[0-9a-fA-F]{2}", k["key_id"]) or not re.fullmatch(
        r"[0-9a-fA-F]{32}", k["encryption_key"]
    ):
        raise ValueError("Key ID or key has the wrong format.")
    if input("Save the key in plain text in schluessel.json? [y/N]: ").strip().lower() == "y":
        alle[adresse] = k
        SCHLUESSELDATEI.write_text(json.dumps(alle, indent=2), "utf-8")
    return k


async def pruefe(plug: SwitchbotRelaySwitch) -> bool:
    d = await lies(plug, "570f7181")
    if len(d) < 17 or d[0] != 1:
        melde(f"  ERROR: unexpected answer to basic data: {d.hex() or 'empty'}")
        melde("  Possible cause: wrong key or weak signal.")
        return False
    melde(f"  Firmware:       {d[16] / 10:.1f}")
    melde(f"  Switched on:    {'yes' if d[2] & 0x80 else 'no'}")

    jetzt = int(time.time())
    d = await lies(plug, f"570f710600{jetzt:08x}{jetzt // 86400 * 86400:08x}")
    if len(d) >= 15 and d[0] == 1:
        m = werte_messung_aus(d)
        melde(f"  Power:          {m['leistung_w']:.1f} W")
        melde(f"  Voltage:        {m['spannung_v']:.1f} V")
        melde(f"  Current:        {m['strom_a']:.3f} A")
        melde(f"  Energy today:   {m['heute_kwh']:.3f} kWh (yesterday {m['gestern_kwh']:.3f} kWh)")
    else:
        melde(f"  Measurements: unexpected answer {d.hex() or 'empty'}")

    d = await lies(plug, "570f0cff")
    if len(d) >= 2 and d[0] == 1:
        melde(f"  Mode:           0x{d[1]:02x} ({MODI.get(d[1], 'SwitchBot default')})")
        melde("  -> The plug understands the mode command.")
    else:
        melde(f"  Mode: not supported, answer {d.hex() or 'empty'}")

    d = await lies(plug, "570f97")
    if len(d) >= 2 and d[0] == 1:
        melde(f"  Custom CA certificate: {'stored' if d[1] == 1 else 'none'}")
    else:
        melde(f"  CA certificate: not supported, answer {d.hex() or 'empty'}")

    d = await lies(plug, "570f99ff")
    if len(d) >= 4 and d[0] == 1:
        port = d[2] | d[3] << 8
        melde(f"  Own server:     {'stored' if d[1] else 'none'} (port {port})")
        melde("  -> The plug understands the server commands.")
    else:
        melde(f"  Own server: not supported, answer {d.hex() or 'empty'}")
    return True


def waehle(plugs: dict, alle: bool = True) -> dict:
    """Asks which plug to use. The nearest one is listed first."""
    liste = sorted(plugs, key=lambda a: plugs[a][1], reverse=True)
    print("\nWhich plug do you want to use?")
    for nr, adresse in enumerate(liste, 1):
        print(f"  {nr} = {adresse} (Signal {plugs[adresse][1]} dBm{', nearest' if nr == 1 else ''})")
    if alle:
        print("  a = all, one after another")
    while True:
        wahl = input("Selection: ").strip().lower()
        if alle and wahl == "a":
            return {a: plugs[a] for a in liste}
        if wahl in [str(n) for n in range(1, len(liste) + 1)]:
            adresse = liste[int(wahl) - 1]
            return {adresse: plugs[adresse]}
        print(f"Please enter 1 to {len(liste)}{' or a' if alle else ''}.")


async def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nur-suchen", action="store_true", help="only list plugs")
    p.add_argument("--sekunden", type=float, default=15, help="search duration in seconds")
    p.add_argument("--adresse", help="only use this plug, e.g. AA:BB:CC:DD:EE:FF")
    arg = p.parse_args()

    plugs = await suche(arg.sekunden)
    if not plugs:
        print("No Plug Mini (EU) found. Move closer and close the SwitchBot app.")
        return 1
    if arg.nur_suchen or len(plugs) == 1 or arg.adresse:
        for adresse, (_, rssi) in plugs.items():
            print(f"  found: {adresse} (Signal {rssi} dBm)")
    if arg.nur_suchen:
        return 0
    if arg.adresse:
        plugs = {a: v for a, v in plugs.items() if a == arg.adresse.upper()}
        if not plugs:
            print(f"{arg.adresse} was not found. Move closer and close the SwitchBot app.")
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
        except Exception as e:  # one plug must not block the others
            melde(f"  ERROR with {adresse}: {type(e).__name__}: {e}")
            ok = False
        finally:
            if plug:
                await plug._execute_forced_disconnect()
    ERGEBNISDATEI.write_text("\n".join(zeilen).strip() + "\n", "utf-8")
    print("\nSaved to ergebnis.txt (without key and password).")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAborted.")
