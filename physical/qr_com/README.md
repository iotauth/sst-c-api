# QR: discovery and proximity check

This directory has two uses of QR codes between the robot and the locker:

- **Discovery:** the locker shows its entity name (`--show-qr`), and the robot scans it (`--scan-qr`) to learn which locker to ask Auth for.
- **`PROXIMITY` → `QR`:** a fresh nonce shown on the locker's display and scanned by the robot's camera.

## Proximity check (`QR`)

1. The robot sends a fresh nonce over the authenticated SST session.
2. The locker renders it as a QR code on its framebuffer.
3. The robot scans with its camera until it decodes that exact nonce or `timeout_ms` passes, and passes only on a match.
4. The robot sends its verdict over the SST session. The locker cannot observe the scan, so it takes the robot's authenticated verdict as its own evidence.

There is no response deadline, so the check does not by itself resist a relay that re-renders the code on a distant display.

Plan parameters (the reference catalog has no `QR` entry; add one under `PROXIMITY` to use it):

```json
{"timeout_ms": 20000}
```

- `timeout_ms`: how long the robot scans, 1 to 120000; 20000 when omitted.

## Files

| File | What it does | In the library |
|---|---|---|
| `qr_io.c/.h` | Discovery (show and scan an entity name), the proximity check and its plan reader. | no, the example compiles it |
| `qr_stream_scan.py` | Keeps one `rpicam-vid` stream running and decodes its frames with `zbarimg` until the code equals the nonce, so the camera does not restart for each attempt. | no, the robot runs it |

## Dependencies

`zbar-tools` and `rpicam-apps` on the robot; `qrencode` and `fbi` on the locker, which needs root for the framebuffer. See [QR](../README.md#qr).

## Tests

There are no unit tests. `tests/check_install.sh` runs a QR encode/decode round trip as a smoke test.
