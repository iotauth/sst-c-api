# Bluetooth LE: RSSI check, response timing and handshake transport

This directory has three uses of Bluetooth LE:

- **`PROXIMITY` → `BLE_RSSI`:** the RSSI of advertising packets that answer a fresh challenge.
- **Optional response timing** for `BLE_RSSI`, over an LE L2CAP link.
- **`--comm_type bluetooth`:** the SST handshake over an LE L2CAP channel instead of TCP.

## RSSI check (`BLE_RSSI`)

Each direction runs once, over the authenticated SST session:
1. The verifier starts scanning, notes the time, and sends a fresh 16-byte nonce.
2. The prover advertises (non-connectable) a 16-byte tag, `HMAC-SHA256(session MAC key, label | direction | nonce)`.
3. The verifier takes the RSSI of each advertising report that carries exactly that tag, until it has `samples` reports or `timeout_ms` passes. It passes only with all `samples` reports and a median of at least `min_rssi_dbm`.

Then the roles swap. Each side judges only its own measurement, and reports its verdict to the peer for information.

Only the session peer can make the tag, and only after the nonce went out, so every sample is fresh. RSSI is signal strength, not a distance bound: a relay that amplifies the signal can make a far peer look near.

Plan parameters (reference catalog):

```json
{"min_rssi_dbm": -60, "samples": 20, "timeout_ms": 10000}
```

An optional `timing` object adds the response-time check below. Its fields are described in [`../physical_com/rssi_check.h`](../physical_com/rssi_check.h).

## Response timing

Over an LE L2CAP link, separate from the SST session, the verifier sends fresh nonces and times the keyed responses. A relay that bridges the BLE link adds its delay here. Every response must carry the right tag. With `"mode": "enforce"`, a response slower than `deadline_us` also fails the check; with `"measure"`, the times are only recorded.

## Files

| File | What it does | In the library |
|---|---|---|
| `ble_adv_rssi.c/.h` | The RSSI protocol and its plan reader. The radio is passed in. | yes |
| `ble_adv_rssi_device.c/.h` | The radio on BlueZ raw HCI: advertising and passive scanning. | no, the example compiles it |
| `ble_timing.c/.h` | The response-time check over L2CAP. | no, the example compiles it |
| `bt_link.c/.h` | An LE L2CAP connection-oriented channel that reads and writes like a TCP socket. | no, the example compiles it |
| `bt_sst_handshake.c/.h` | The SST handshake over `bt_link`. The session keeps the Bluetooth socket, so later secure messages also go over Bluetooth. | no, the example compiles it |

## Dependencies

BlueZ (`libbluetooth-dev`, `bluez`), Linux only, and root for advertising and raw HCI. The robot needs the locker's public LE address (`--bt-peer`). The example's `--ble-timing-psm` and `--ble-timing-interval-units` set the timing link. See [Bluetooth: BlueZ](../README.md#bluetooth-bluez).

## Tests

`tests/ble_adv_rssi_test.c` runs both roles of the RSSI check with a simulated radio.
