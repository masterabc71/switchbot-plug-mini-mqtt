# MQTT protocol of the Plug Mini (EU), firmware 0.8

**English** | [Deutsch](PROTOKOLL.md)

Determined by analysing the firmware. The "Tested" column shows what has been confirmed on a real plug.

In the examples, `AABBCCDDEEFF` stands for the Bluetooth MAC of the plug without colons. After the plug has been added in the app, this is also the `<ID>` in the topics.

## Topics

| Direction | Topic |
|---|---|
| Command to the plug | `switchlink/<ID>/app_to_link`, QoS 0, **no retain** |
| Answer from the plug | `switchlink/<ID>/link_to_app` |
| Status, unsolicited | `$aws/rules/bi_wifi_data_report/switchlink/<ID>/link_to_shadow` |
| Energy, unsolicited | `$aws/rules/bi_plug_report_power_consumption_v1/switchlink/<ID>/link_to_history` |

- A subscription to `#` does not show topics starting with `$`. Subscribe to `$aws/rules/#` for those.
- The plug's user must be allowed to publish to `$aws/rules/#`.
- Current values are only sent on request.

## Message

`BCD FF0100` + length of the rest (3 hex digits) + space + sequence number (2 hex digits) + MAC + length of the command in characters (2 hex digits) + command

| Purpose | Example |
|---|---|
| Switch state | `BCD FF0100018 01AABBCCDDEEFF08570f7181` |
| Turn on | `BCD FF010001c 03AABBCCDDEEFF0c570f70010100` |
| LED dark | `BCD FF010001a 05AABBCCDDEEFF0a570f700202` |

**Answer**, characters counted from 0: 14–15 = sequence number of the request, 16–27 = MAC, from 28 on the answer bytes in hex. Byte 0 = `01` means success. All answers arrive on the same topic, so match them by sequence number.

## Commands

| Purpose | Command | Tested |
|---|---|---|
| Switch state | `570f7181`: byte 2 bit `0x80` = on, byte 16 / 10 = firmware | yes |
| Measurements | `570f710600` + now + start time, 4 bytes Unix time each | yes |
| On / off | `570f70010100` / `570f70010000` | yes |
| Toggle | `570f70010200` | no |
| Set power-on behaviour | `570f7010` + value + `ff`: `00` on, `01` off, `02` last state | yes |
| Read power-on behaviour | `570f7010ffff`: byte 1 = value | yes |
| LED lit when switched on | `570f700201` | yes |
| LED stays dark | `570f700202` | yes |
| Read LED setting | `570f7102`: byte 1 = `01` on, `00` off | yes |
| Turn off after a time | `570f70050001` + time (3 bytes, presumably seconds) + `0000` | no |
| Turn on after a time | `570f70050001` + time (3 bytes) + `0100` | no |
| Cancel / read countdown | `570f70050000` / `570f710500` | no |

- For the power-on behaviour, "tested" means writing the value and reading it back. Value `03` is a special case, do not use it.
- Only `01` and `02` are valid for the LED. The plug also confirms other values but changes nothing. Status signals may still blink.

### Measurements

| Bytes | Value | Conversion |
|---|---|---|
| 1–3 | Energy since the start time | / 60000 = kWh |
| 4–6 | Energy in the 24 hours before that | / 60000 = kWh |
| 7–8 | On-time since the start time | minutes |
| 9–10 | Voltage | / 10 = V |
| 11–12 | Current | / 1000 = A |
| 13–14 | Power | / 10 = W |

The programs use midnight UTC as the start time. According to the code, other start times are possible, for example local midnight. The plug remembers about 4 days in half-hour steps.

## Do not use

| Command | Reason |
|---|---|
| `57000d…` | contains factory reset and factory test, which differ by a single digit |
| `570f9440` | deletes the MQTT setup |
| `570f7008…` | changes the overload protection, **fire hazard** |

## Setup via Bluetooth

Encrypted via [PySwitchbot](https://github.com/sblibs/pySwitchbot). Multi-byte values in this section are little endian.

| Purpose | Command |
|---|---|
| Read mode | `570f0cff`: `20` = own server, `00` = SwitchBot default |
| Write CA | header `570f96ff` + length (2 bytes) + byte sum (4 bytes), then `570f96` + sequence number from `00` + block |
| Verify CA | `570f97`: byte 1 = `01` if present, 2–5 = byte sum |
| Write address | header `570f98ff` + length (1 byte) + port (2 bytes), then `570f98` + sequence number + block |
| Verify address | `570f99ff`: byte 1 = length, 2–3 = port |
| Write user / password | `570f9a` / `570f9c` + total length + sequence number + block |
| Activate own server | `570f0c20`: `01` = accepted, `02` = data missing |

Blocks of at most 12 bytes, larger ones could overflow a buffer in the plug. CA max. 1536 bytes, address 96 bytes, user and password 64 bytes each.
