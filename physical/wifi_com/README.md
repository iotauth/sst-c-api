# Wi-Fi: RSSI check and response timing

For **`PROXIMITY` → `WIFI_RSSI`**, the two endpoints bring up a direct Wi-Fi link between them on a second Wi-Fi interface (a USB dongle): the locker is the access point and the robot is the station. Auth puts a fresh SSID and passphrase for this link in each plan. The link is used only for measuring; it does not carry the SST session.

## RSSI check

Both sides sample the RSSI of the link at the same time, `samples` times every `interval_ms`:
- For each sample, a side pings the peer and takes the driver's RSSI only after the count of frames received from the peer has grown, so a cached RSSI of an older frame is never used.
- Each side judges its own median against `min_rssi_dbm`, and reports its verdict to the peer over the SST session for information.

The protocol is `physical_com/rssi_check.c`; this directory has the radio side. RSSI is signal strength, not a distance bound: a relay that amplifies the signal can make a far peer look near.

Plan parameters (reference catalog), plus `ssid` and `password`, which Auth adds to each plan:

```json
{"min_rssi_dbm": -60, "samples": 20, "interval_ms": 100}
```

An optional `timing` object adds the response-time check below. Its fields are described in [`../physical_com/rssi_check.h`](../physical_com/rssi_check.h).

## Response timing

Over a socket on the measured link, the verifier sends fresh nonces and times the keyed responses (a truncated HMAC-SHA256 under the session key). A relay that bridges the Wi-Fi link adds its delay here. Every response must carry the right tag. With `"mode": "enforce"`, a response slower than `deadline_us` also fails the check; with `"measure"`, the times are only recorded.

## Files

| File | What it does | In the library |
|---|---|---|
| `wifi_rssi_device.c/.h` | Reads the peer's RSSI from `iw dev <iface> station dump`, sends the pings, and opens the measurement socket on the link. It refuses an interface with no peer or several peers. | no, the example compiles it |
| `wifi_timing.c/.h` | The response-time check. | no, the example compiles it |
| `wifi_link.sh` | Brings the link up (`ap` or `sta`) or down on `WIFI_IFACE`, with fixed addresses 192.168.77.1 (AP) and 192.168.77.2 (station). Every `up` arms a systemd timer that takes the link down after a few minutes. It refuses `wlan0`. | no, a script |

## Dependencies

`iw`, `ping`, `hostapd`, `wpa_supplicant`, NetworkManager and systemd, and `sudo` for the script. The example's `--wifi-iface` (default `wlan1`), `--wifi-link-script`, `--wifi-link-minutes`, `--wifi-measure-port` and, on the robot, `--wifi-peer` set up the link. See [Wi-Fi RSSI: measurement link](../README.md#wi-fi-rssi-measurement-link).

## Tests

`tests/wifi_rssi_device_test.c` (parsing `iw station dump`, and sampling only fresh RSSI) and `tests/rssi_check_test.c` (the protocol and the `timing` settings).
