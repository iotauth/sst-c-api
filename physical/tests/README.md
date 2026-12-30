# Tests for `sst-physical`

## Unit tests

Build with `SST_BUILD_PHYSICAL=ON` and run `ctest`:

```bash
cmake -S . -B build -DSST_BUILD_PHYSICAL=ON   # from the sst-c-api root
cmake --build build && (cd build && ctest)
```

They need no hardware. The protocol tests run both roles over socketpairs with simulated links; `freshness_test` and `wifi_rssi_device_test` call the code directly, with injected times or a simulated radio.

| Test | Covers |
|---|---|
| `freshness_test.c` | the action gate: required checks, evidence age, `DUMMY`, start-once |
| `hk_test.c` | the HK exchange for IR and LiFi: glitched and lost symbols, wrong or expired keys, corrupted control messages, register domain separation |
| `rssi_check_test.c` | the mutual RSSI check and the `timing` plan settings |
| `wifi_rssi_device_test.c` | parsing `iw station dump`, and the fresh sampler (only RSSI from a newly received frame) |
| `ultrasonic_echo_test.c` | the keyed ultrasound echo |
| `ble_adv_rssi_test.c` | the BLE RSSI check |
| `uwb_range_test.c`, `uwb_locate_test.c` | UWB ranging and trilateration |

The Python tool `ambient_audio` has its own tests in `ambient_audio_com/ambient_audio/tests/`.

## Checking an installation

`check_install.sh` builds everything, checks a machine's dependencies, runs smoke tests and, with `--hw`, opens the local hardware:

```bash
physical/tests/check_install.sh                    # every module
physical/tests/check_install.sh ir bluetooth       # some modules
sudo physical/tests/check_install.sh --hw ir lifi  # with hardware
```

See [Checking an installation](../README.md#checking-an-installation) for what it reports and its settings.
