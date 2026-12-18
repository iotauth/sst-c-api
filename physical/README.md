# Physical-context checks

Auth can attach a *verification plan* to a session key. The plan names the physical checks an action needs (for example `PROXIMITY`), the method Auth selected for each check (for example `IR`), the method's parameters, and how fresh the evidence must be. The code in this directory reads that plan, runs the selected method with the peer over the authenticated SST session, and gates the action on fresh, passing evidence.

The core library (`../src`) does not depend on this directory. It is built only when asked for:

```bash
cmake -S . -B build -DSST_BUILD_PHYSICAL=ON   # from entity/c
cmake --build build && (cd build && ctest)
```

This builds the static library `sst-physical`, which holds the plan reader, the action gate and each method's protocol logic, together with its unit tests. The exception is the optional response timing of `WIFI_RSSI` and `BLE_RSSI` (`wifi_com/wifi_timing.c`, `bluetooth_com/ble_timing.c`): only `examples/physical_presence` compiles it, and it has no unit tests. Code that touches devices (GPIO, sound cards, Bluetooth, serial ports, Wi-Fi) is not part of the library. `examples/physical_presence` (the `robot` and `locker` programs) compiles each device adapter when that adapter's dependencies are found, and turns `SST_BUILD_PHYSICAL` on itself.

To check what is installed on a machine, run:

```bash
physical/tests/check_install.sh          # build + dependencies + smoke tests
sudo physical/tests/check_install.sh --hw   # also open the local hardware
```

See [Checking an installation](#checking-an-installation).

## Modules

| Directory | Plan check → method | What it does | Hardware |
|---|---|---|---|
| `physical_com/` | all | Plan reader (`plan_json`), action gate (`freshness`), mutual HK rapid-bit exchange shared by IR and LiFi (`hk`), mutual RSSI check (`rssi_check`), control messages over the SST session (`session_ctl`) | none |
| `ir_com/` | `PROXIMITY` → `IR` | IR link (38 kHz) for the HK exchange, and an SST handshake transport (`--comm_type ir`) | IR LED + IR receiver on each side; Raspberry Pi 4 or earlier |
| `lifi_com/` | `PROXIMITY` → `LIFI` | Visible-light link for the HK exchange, and an SST handshake transport (`--comm_type lifi`) | LED + TEMT6000 sensor on each side; Raspberry Pi 4 or earlier |
| `ultrasonic_com/` | `PROXIMITY` → `ULTRASOUND` | Keyed ultrasound echo with a response deadline, and an SST handshake over ggwave (`--comm_type ultrasound`) | microphone + speaker on each side |
| `ambient_audio_com/` | `SHARED_ACOUSTIC_ENVIRONMENT` → `AMBIENT_AUDIO` | Both sides record the same time window; the recordings are compared by the Python `ambient_audio` tool | microphone on each side |
| `bluetooth_com/` | `PROXIMITY` → `BLE_RSSI` | BLE advertisement RSSI, optional response timing over an L2CAP link, and an SST handshake over Bluetooth (`--comm_type bluetooth`) | Bluetooth LE adapter |
| `wifi_com/` | `PROXIMITY` → `WIFI_RSSI` | RSSI over a dedicated Wi-Fi link that the endpoints bring up with Auth-provisioned credentials, plus optional response timing | second Wi-Fi interface (USB dongle) on each side |
| `uwb_com/` | `PROXIMITY` → `UWB`, `POSITION_IN_REGION` → `UWB_POSITION` | UWB two-way ranging (median distance), and trilateration against fixed anchors | Qorvo DWM3001CDK boards over USB serial |
| `camera_com/` | `HUMAN_PRESENCE` → `CAMERA_PERSON` | The Python `human_presence` person detector on one camera frame | Pi camera (robot) |
| `tests/` | | Unit tests and `check_install.sh` | none |

Each directory has its own README.

The example ([`examples/physical_presence`](../examples/physical_presence/README.md)) also runs these checks. `check_install.sh` covers them too:

| Check → method | Where | Hardware |
|---|---|---|
| `PROXIMITY` → `QR` | robot scans the locker's QR code (`qr_stream_scan.py`); locker shows it (`qr_io.h`) | Pi camera (robot), display on the framebuffer (locker) |
| `TEMPERATURE_CHECK` → `THERMOMETER`, `HUMIDITY_CHECK` → `HUMIDITY` | `temp_sensor.h` reads an ESP32 that streams `TEMP=<c> HUM=<%>` | ESP32 over USB serial (locker) |

`DUMMY` needs no hardware. It is never accepted as evidence.

For each check, Auth selects the first method in its catalog (`examples/physical_context_challenges/challenges.json` in the iotauth repository) whose sensors and actuators both endpoints have: those their graph entries register, narrowed for the requester by any `resources` its request names. Catalog order is the priority. To run a particular method, move it ahead of the others, or leave the capabilities that earlier methods need out of the graph. The reference catalog has no `QR` entry; add one under `PROXIMITY` to use it.

## Installing dependencies

The commands are for Raspberry Pi OS / Debian. Everything except the core build is Linux only. After installing a dependency, rebuild the example: CMake decides at configure time which adapters to compile.

### Core (always)

```bash
sudo apt-get install -y build-essential cmake libssl-dev
```

### IR and LiFi: pigpio

pigpio is not packaged on current Raspberry Pi OS. Build it from source:

```bash
git clone https://github.com/joan2937/pigpio.git
cd pigpio && make && sudo make install
```

- `robot` and `locker` must run as root when IR or LiFi is used, even with `--comm_type tcp`.
- Stop `pigpiod` if it is running: the library and the daemon cannot both own the GPIO.
- pigpio supports the Raspberry Pi 4 and earlier.
- IR pins are fixed at BCM TX 27 / RX 14 (active-low receiver).
- LiFi pins default to BCM TX 23 / RX 22. Change them with `--lifi-tx-gpio`, `--lifi-rx-gpio` and `--lifi-led-active-low`.
- Wiring and protocol details: [`ir_com/README.md`](ir_com/README.md) and [`lifi_com/README.md`](lifi_com/README.md).

### Ultrasound: ALSA and ggwave

```bash
sudo apt-get install -y libasound2-dev alsa-utils g++
git clone https://github.com/ggerganov/ggwave.git physical/ultrasonic_com/ggwave   # from entity/c
```

- ggwave is built from that source tree. It is not installed system-wide.
- Choose the sound cards with `--mic` and `--spk` (defaults `plughw:1,0` and `plughw:2,0`). `arecord -l` and `aplay -l` list the cards.

### Ambient audio: arecord and the Python tool

```bash
sudo apt-get install -y alsa-utils python3-numpy python3-scipy
# or: pip install -r physical/ambient_audio_com/ambient_audio/requirements.txt   (from the sst-c-api root)
```

- Recording uses `arecord` on the `--mic` card.
- The comparison runs `python3 -m ambient_audio`, so `physical/ambient_audio_com` must be on `PYTHONPATH`. Set `AMBIENT_AUDIO_CMD` to run it another way.

### Bluetooth: BlueZ

```bash
sudo apt-get install -y libbluetooth-dev bluez
```

- `robot` and `locker` need root for advertising and raw HCI commands.
- The robot needs the locker's public LE address (`--bt-peer`).

### Wi-Fi RSSI: measurement link

```bash
sudo apt-get install -y iw iputils-ping hostapd wpasupplicant network-manager
```

- The RSSI reader always compiles. At run time it calls `/usr/sbin/iw` and `/usr/bin/ping`; these paths are fixed.
- `wifi_com/wifi_link.sh` brings the link up on the dongle (`--wifi-iface`, default `wlan1`) and leaves `wlan0` alone:
  - the locker is the access point (`hostapd`);
  - the robot is the station (`wpa_supplicant`).
- Pass the script with `--wifi-link-script`. It needs `sudo`, NetworkManager (`nmcli`) and systemd (`systemd-run` arms the link's auto-down timer).

### UWB: serial access

- The UWB serial driver always compiles; nothing needs to be installed.
- The board is found under `/dev/serial/by-id/usb-Nordic_Semiconductor_nRF52_USB_Product_*`, or given with `--uwb-dev`.
- `UWB_POSITION` also needs the anchors (`--uwb-anchor-dev`, repeatable, locker).
- The user needs access to the serial port:

```bash
sudo usermod -aG dialout $USER   # then log in again
```

### QR

```bash
sudo apt-get install -y zbar-tools rpicam-apps   # robot: camera + decoder
sudo apt-get install -y qrencode fbi             # locker: render + show on /dev/fb0
```

The locker shows its code with `--show-qr` and the robot scans with `--scan-qr`. `fbi` needs root.

### Human presence: OpenCV and the model

```bash
sudo apt-get install -y python3-opencv rpicam-apps
```

Then download the MobileNet-SSD files into `physical/camera_com/human_presence/models/`. The commands are in [`camera_com/human_presence/README.md`](camera_com/human_presence/README.md). The robot runs `python3 -m human_presence`, so `physical/camera_com` must be on `PYTHONPATH`. Set `HUMAN_PRESENCE_CMD` to run it another way.

### Temperature and humidity: ESP32 over serial

- Nothing needs to be installed.
- The locker reads `--temp-dev` (default `/dev/ttyUSB0`, 115200 baud).
- The user needs to be in the `dialout` group, as for UWB.

## Checking an installation

`tests/check_install.sh` builds `sst-physical`, its unit tests and `robot`/`locker` in `physical/tests/build`. Then it reports, per module:

- **build:** whether the module's adapter was compiled in. If not, it prints the install command.
- **deps:** the commands and Python modules the module calls at run time.
- **smoke:** short runs that need no peer and no hardware:
  - the unit tests (`ctest`);
  - a QR encode/decode round trip;
  - the ambient-audio similarity tests;
  - the person detector on a blank image.
- **hw:** whether the Bluetooth adapter, the Wi-Fi interface and the UWB and ESP32 serial ports are present (and the serial ports readable and writable). With `--hw` it also opens the local hardware, without contacting a peer:
  - starts pigpio and reads the IR/LiFi pins (needs root);
  - opens the sound cards for one second (records from the mic, plays silence on the speaker);
  - checks that the Bluetooth adapter is powered and queries the Wi-Fi interface (`iw dev <iface> info`);
  - reads one `TEMP=` line from the ESP32;
  - looks for the camera (`rpicam-hello --list-cameras`) and takes one camera frame through the person detector.

```bash
physical/tests/check_install.sh                    # every module
physical/tests/check_install.sh ir bluetooth       # some modules (core is always included)
sudo physical/tests/check_install.sh --hw ir lifi  # with hardware; ir/lifi need root
MIC=plughw:3,0 physical/tests/check_install.sh --hw ultrasound
```

How to read the result:
- `FAIL` means something needed is missing or broken, and is printed with an install command. The script exits with 1 if any check fails.
- `WARN` means hardware that is not attached or not reachable, such as no `wlan1` or no serial device.
- `SKIP` means a check that does not apply here (Linux-only modules on another OS, or `--hw` without root).

Device settings can be overridden with environment variables: `MIC`, `SPK`, `LIFI_TX_GPIO`, `LIFI_RX_GPIO`, `WIFI_IFACE`, `UWB_DEV`, `TEMP_DEV`, `BUILD_DIR`.

The check covers one machine. A full method run needs both endpoints and Auth. `examples/test_physical_presence.sh` in the iotauth repository runs Auth, locker and robot on localhost.

## Unit tests

They run with `ctest` when `SST_BUILD_PHYSICAL=ON`, and need no hardware. The protocol tests run both roles over socketpairs with simulated links; `freshness_test` and `wifi_rssi_device_test` call the code directly, with injected times or a simulated radio.

| Test | Covers |
|---|---|
| `tests/freshness_test.c` | action gate: required checks, evidence age, `DUMMY`, start-once |
| `tests/hk_test.c` | HK exchange for IR and LiFi: glitched and lost symbols, wrong or expired keys, corrupted control messages, register domain separation |
| `tests/rssi_check_test.c` | mutual RSSI check and the `timing` plan settings |
| `tests/wifi_rssi_device_test.c` | parsing `iw station dump`, and the fresh sampler (only RSSI from a newly received frame) |
| `tests/ultrasonic_echo_test.c` | keyed ultrasound echo |
| `tests/ble_adv_rssi_test.c` | BLE RSSI check |
| `tests/uwb_range_test.c`, `tests/uwb_locate_test.c` | UWB ranging and trilateration |
