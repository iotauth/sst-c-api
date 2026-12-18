# Physical presence example: robot and locker

Two programs that use Auth's verification plans and the `sst-physical` library ([`../../physical`](../../physical/README.md)):

- **`robot`** is the requester. It asks Auth for keys for two actions and runs the checks each plan names.
- **`locker`** is the target. It opens only for a key issued for `RETRIEVE_ITEM`, and only after its own checks pass.

The policies, graph and method catalog are in the iotauth repository (`$SST_ROOT`): `examples/configs/physical_presence.graph`, `examples/policies/physical_presence.json` and `examples/physical_context_challenges/challenges.json`.

## What happens

1. The robot gets a key for `GRIP_ITEM`. Its plan has the local check `HUMAN_PRESENCE`: the robot takes a camera frame and grips only if no person is in view and its action gate allows.
2. With `--scan-qr`, the robot reads the locker's name from the QR code the locker shows (`--show-qr`). Without it, the robot uses `net1.locker1`.
3. The robot gets a key for `RETRIEVE_ITEM` on that locker and runs the SST handshake with it, over the transport chosen by `--comm_type`.
4. Both sides run the plan's cooperative check (for example `PROXIMITY` by IR) over the SST session.
5. The locker runs its own local checks (`TEMPERATURE_CHECK`, `HUMIDITY_CHECK`, read from an ESP32), then opens only if its gate allows.

Each side refuses its action without fresh, passing evidence for every check in the plan's `requiredChecks`.

## Build

```bash
cd "$SST_ROOT/entity/c/examples/physical_presence"
cmake -S . -B build
cmake --build build
```

This turns on `SST_BUILD_PHYSICAL` itself. CMake compiles each device adapter only when its dependencies are found (pigpio for IR and LiFi, ALSA and ggwave for ultrasound, BlueZ for Bluetooth), so rebuild after installing one. See [Installing dependencies](../../physical/README.md#installing-dependencies), and run `physical/tests/check_install.sh` to see what a machine has.

## Run

Follow the [shared Auth setup](../README.md#shared-auth-setup), but generate the credentials and Auth database with the physical presence files:

```bash
cd "$SST_ROOT/examples"
./generateAll.sh -g configs/physical_presence.graph -po policies/physical_presence.json \
    -ch physical_context_challenges/challenges.json -p asdf
```

Start Auth101, then, from `build/`:

```bash
./locker ../locker.config --comm_type tcp
./robot ../robot.config            # in another terminal
```

On one machine without the hardware, `$SST_ROOT/examples/test_physical_presence.sh` runs Auth, the locker and the robot together, with a stub person detector.

## Options

Both programs:

| Option | Meaning |
|---|---|
| `--comm_type tcp\|ir\|lifi\|ultrasound\|bluetooth` | Transport for the SST handshake. Checks always run after the handshake. |
| `--require-<method>` | Stop unless Auth selected that method: `--require-ir-hk`, `--require-lifi-hk`, `--require-ultrasound-echo`, `--require-ambient-audio`, `--require-ble-rssi`, `--require-wifi-rssi`, `--require-uwb`, `--require-uwb-position`, `--require-qr`. |
| `--mic`, `--spk` | ALSA sound cards (default `plughw:1,0`, `plughw:2,0`). |
| `--uwb-dev` | UWB board serial port. |
| `--wifi-iface`, `--wifi-link-script`, `--wifi-link-minutes`, `--wifi-measure-port` | The Wi-Fi measurement link, brought up only when the plan selects `WIFI_RSSI`. |
| `--ble-timing-psm`, `--ble-timing-interval-units` | The BLE timing link, used only when the plan asks for it. |
| `--lifi-tx-gpio`, `--lifi-rx-gpio`, `--lifi-led-active-low` | LiFi wiring (default BCM 23 and 22). |

Robot only: `--bt-peer <locker LE address>`, `--wifi-peer <locker address on the Wi-Fi link>`, `--scan-qr`.

Locker only: `--uwb-anchor-dev <port>` (repeatable, in the plan's anchor order), `--temp-dev <port>` (default `/dev/ttyUSB0`), `--show-qr`.

## Files

| File | What it does |
|---|---|
| `robot.c`, `locker.c` | The two programs. |
| `robot.config`, `locker.config` | Their SST entity configs. Credential paths are relative to `build/`. |
| `cooperative_check.h` | Runs the cooperative method the plan selected, on either side. |
| `physical_options.h` | Command-line options, the local-check freshness rule, and the Wi-Fi link setup. |
| `qr_io.h`, `qr_stream_scan.py` | QR display on the locker (`qrencode`, `fbi`) and scanning on the robot (`rpicam-vid`, `zbarimg`). |
| `temp_sensor.h` | Reads `TEMP=<c> HUM=<%>` lines from the ESP32 over USB serial. |
| `CMakeLists.txt` | Builds both programs and finds each adapter's dependencies. |
