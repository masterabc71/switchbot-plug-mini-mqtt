# SwitchBot Plug Mini (EU) on your own MQTT server

**English** | [Deutsch](README.de.md)

Switches a SwitchBot Plug Mini (EU, W7732300) to your own MQTT server. Switching and power measurements then run inside your home network, without the SwitchBot cloud. The original firmware stays on the plug and the case stays closed.

The plug has a built-in, undocumented mode for this. The programs in this repository set it up via Bluetooth.

> **Unofficial project**, not affiliated with SwitchBot and without any warranty. Use at your own risk. The setup resets the plug to factory settings.

## Status

- **Everything works with firmware 0.8**, tested with two plugs. **Higher firmware versions have not been tested.** The programs show a notice in that case but do not stop.
- Tested: switching over to MQTT, turning the plug on and off, measurements, setting the power-on behaviour, LED indicator.
- Not tested yet: long-term operation, accuracy of the measurements, whether Matter still works afterwards.

## Home Assistant

The matching integration is a separate project: **[Switchbot Plug 2 MQTT](https://github.com/masterabc71/switchbot-plug-2-mqtt)**. It provides the switch, the measurements and the settings for power-on behaviour and LED in Home Assistant.

This project connects the plug to your MQTT server, the integration then brings it into Home Assistant. So do the [setup](#setup) here first.

## Requirements

- Windows PC with Bluetooth, close to the plug
- **Python 3.11 or newer**, including the Python launcher `py`. Older versions do not work because PySwitchbot 3.15.1 requires at least 3.11.
- MQTT server with TLS, for example Mosquitto, and a separate user for the plugs
- SwitchBot app and SwitchBot account, only for the setup

### Tested Python versions

| Python | Installation and tests without a plug | With a real plug |
|---|---|---|
| 3.11.9 | yes | no |
| 3.14.11 | yes | no |
| 3.15.3 | yes | yes |

## Preparation

### 1. Certificates

The plug only connects via TLS and needs the CA certificate of the server (PEM, max. 1536 bytes). A small CA of your own is sufficient. On Linux, adjust the IP address:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Plug MQTT CA" -out ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out mqtt.key
openssl req -new -key mqtt.key -subj "/CN=mqtt" -out mqtt.csr
echo "subjectAltName=IP:192.168.1.10" > san.txt
openssl x509 -req -in mqtt.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -sha256 -extfile san.txt -out mqtt.crt
```

`mqtt.crt` and `mqtt.key` belong on the MQTT server, `ca.crt` goes into this folder. Keep `ca.key` secret and do not copy it anywhere.

### 2. Configuration

Copy `config.example.json` to `config.json` and fill it in:

| Key | Meaning |
|---|---|
| `host` | name or IP address of the MQTT server |
| `port` | TLS port, usually 8883 |
| `benutzer` | MQTT user for the plugs |
| `ca_datei` | file name of the CA certificate |

The program asks for the password every time and does not store it.

## Setup

Preferably with nothing connected to the plug. Close the SwitchBot app while running the programs, otherwise it blocks the Bluetooth connection.

1. `start.cmd` fetches the Bluetooth key from your SwitchBot account and shows the firmware version. 0.8 has been tested, use higher versions at your own risk.
2. `einrichten.cmd ruecksetzen` resets the plug to factory settings. Wi-Fi, schedules and keys are deleted.
3. Add the plug to the app again within about 10 minutes. If a firmware update is offered, it is best to decline it. Close the app.
4. `start.cmd` fetches the new key.
5. `einrichten.cmd` transfers the server data and switches over.
6. **Unplug the plug and plug it back in.** It does not connect before that.

To check the result, `einrichten.cmd mitlesen` shows the messages of the plug. `abfragen`, `ein` and `aus` test measurements and switching.

To use the plug in Home Assistant, now install the [integration](https://github.com/masterabc71/switchbot-plug-2-mqtt). A plug only announces itself when it powers up. If the integration does not list it, unplug it briefly or enter its Bluetooth MAC manually.

### Commands

The output of the programs is in English, the command names are German.

| Command | Effect |
|---|---|
| `start.cmd` | fetch the key and read the plug, changes nothing on the plug |
| `einrichten.cmd` | set up: transfer the server data and switch over |
| `einrichten.cmd ruecksetzen` | factory reset |
| `einrichten.cmd status` | read the plug via Bluetooth |
| `einrichten.cmd mitlesen` | listen: show MQTT messages |
| `einrichten.cmd abfragen` | query switch state and measurements via MQTT |
| `einrichten.cmd ein` / `aus` | turn on / off via MQTT |
| `einrichten.cmd zurueck` | delete the server data, see below |

### Why the factory reset is necessary

If a certain entry (`lg-connserv`) is missing from the plug's memory, the firmware discards the CA certificate at startup, according to my code analysis. The plug is then on the Wi-Fi but never contacts the MQTT server, and the LED blinks. The factory reset creates the entry.

## Please note

- **Only use `einrichten.cmd zurueck` if you want to stop using your own MQTT server.** It also deletes the entry mentioned above, so the whole setup including the app is needed again.
- **Avoid firmware updates if possible**, because versions higher than 0.8 have not been tested. According to the code, version 0.11 discards the CA certificate in the same way if the entry above is missing.
- According to the code, the plug does not check the server certificate strictly. Do not use the MQTT password anywhere else.
- `schluessel.json` contains the Bluetooth key in plain text if you choose to save it. The file is listed in `.gitignore`.
- `registrieren` was not needed in testing, and `reparieren` did not help. Both are only there for experiments.

## Protocol

Structure of the MQTT messages, commands and measurements: [docs/PROTOCOL.md](docs/PROTOCOL.md)

## Tests

They run without Bluetooth, network or a plug:

```powershell
.venv\Scripts\python.exe -m unittest discover tests
```

## License

[MIT](LICENSE)
