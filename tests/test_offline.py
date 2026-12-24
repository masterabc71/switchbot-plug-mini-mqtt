"""Tests ohne Bluetooth, ohne Netzwerk und ohne echten Plug: python -m unittest discover tests"""
import asyncio
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import plug_einrichten as e
import plug_test

MAC = "AABBCCDDEEFF"


class Nachrichten(unittest.TestCase):
    def test_aufbau(self):
        self.assertEqual(e.baue_nachricht(MAC, 1, "570f7181"), "BCD FF0100018 01AABBCCDDEEFF08570f7181")
        self.assertEqual(e.baue_nachricht(MAC, 3, "570f70010100"), "BCD FF010001c 03AABBCCDDEEFF0c570f70010100")

    def test_fremde_befehle_gesperrt(self):
        for befehl in ("57000d04", "570f9440", "570f7008010101", "570f700103"):
            with self.assertRaises(PermissionError):
                e.baue_nachricht(MAC, 1, befehl)

    def test_antwort(self):
        text = "BCD FF0100010 02AABBCCDDEEFF0180"
        self.assertEqual(e.lies_antwort(text, MAC, 2), bytes.fromhex("0180"))
        self.assertIsNone(e.lies_antwort(text, MAC, 3))
        self.assertIsNone(e.lies_antwort(text, "001122334455", 2))

    def test_messwerte(self):
        d = bytes.fromhex("01" "00ea60" "000000" "0000" "08fc" "01c2" "03e8")
        self.assertEqual(plug_test.werte_messung_aus(d), {
            "heute_kwh": 1.0, "gestern_kwh": 0.0, "spannung_v": 230.0, "strom_a": 0.45, "leistung_w": 100.0})


class Bluetooth(unittest.TestCase):
    def test_werksreset_nicht_ueber_normalen_weg(self):
        plug = mock.Mock(_send_command=mock.AsyncMock())
        for befehl in ("57000d04", "57000d01", "57000d80"):
            with self.assertRaises(PermissionError):
                asyncio.run(e.sende(plug, befehl, "Test"))
        plug._send_command.assert_not_called()

    def test_andere_firmware_nur_hinweis(self):
        for version, erwartet in ((8, 0), (11, 1)):
            daten = bytes([1] + [0] * 15 + [version])
            ausgabe = io.StringIO()
            with (mock.patch.object(e, "sende", mock.AsyncMock(return_value=daten)),
                  mock.patch.object(e, "_gemeldet", set()), contextlib.redirect_stdout(ausgabe)):
                asyncio.run(e.pruefe_firmware(None))
                asyncio.run(e.pruefe_firmware(None))  # zweiter Aufruf meldet nichts mehr
            self.assertEqual(ausgabe.getvalue().count("HINWEIS"), erwartet)


class Dateien(unittest.TestCase):
    def setUp(self):
        ordner = tempfile.TemporaryDirectory()
        self.addCleanup(ordner.cleanup)
        self.ordner = Path(ordner.name)

    def test_id_eines_fremden_plugs_wird_nicht_verwendet(self):
        datei = self.ordner / "m.txt"
        datei.write_text(f"10:00:00 switchlink/{MAC}/link_to_app\n    {MAC}\n", "utf-8")
        with mock.patch.multiple(e, MITSCHNITT=datei, IDS=self.ordner / "ids.json"):
            self.assertEqual(e.finde_id(MAC), MAC)
            with self.assertRaises(e.Fehler):
                e.finde_id("001122334455")

    def test_ca_pruefung(self):
        ca = self.ordner / "ca.crt"
        with mock.patch.object(e, "CA_DATEI", ca):
            for inhalt in (None, b"kein Zertifikat", b"x" * 1537):
                if inhalt is not None:
                    ca.write_bytes(inhalt)
                with self.assertRaises(e.Fehler):
                    e.lies_ca()

    def test_konfig_pruefung(self):
        for host, port, benutzer, gut in (("192.168.1.10", 8883, "plug", True), ("", 8883, "plug", False),
                                          ("mqtts://x", 8883, "plug", False), ("x", "8883", "plug", False),
                                          ("x", 8883, "", False)):
            with mock.patch.multiple(e, HOST=host, PORT=port, BENUTZER=benutzer):
                if gut:
                    e.pruefe_konfig()
                else:
                    self.assertRaises(e.Fehler, e.pruefe_konfig)


if __name__ == "__main__":
    unittest.main()
