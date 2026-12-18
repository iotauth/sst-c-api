# UWB: ranging and position

This directory has two UWB checks. Both run after the SST handshake, over the SST session; the UWB radios only range and carry no session data.

- **`PROXIMITY` → `UWB`:** the two endpoints measure the distance between them.
- **`POSITION_IN_REGION` → `UWB_POSITION`:** the target locates the requester against fixed anchors.

The radios use a FiRa session ID and a static STS value derived from the SST session key and a fresh nonce. The side that measures picks the nonce for each run and sends it over the SST session, so the radios range only with a peer holding the same session key, and a later run under the same key does not reuse the STS. A static STS is an 8-byte value, weaker than a dynamic STS key.

## Ranging (`UWB`)

Only the side that starts a FiRa DS-TWR session gets the distance, so the check runs twice with the roles swapped. Each side takes `samples` ranges within `timeout_ms`, and passes only with all of them and a median of at most `max_distance_cm`. It reports its verdict to the peer for information.

Plan parameters (reference catalog):

```json
{"max_distance_cm": 150, "samples": 20, "timeout_ms": 10000}
```

## Position (`UWB_POSITION`)

The target has several anchors at known coordinates, and the requester has one board:
1. Each anchor ranges with the requester's board.
2. The target solves the requester's (x, y) from those distances.
3. The target passes when that position is within `tolerance_cm` of the `expected` point, and sends its verdict.

The requester does not measure; it takes the target's authenticated verdict as its evidence.

Plan parameters (reference catalog):

```json
{"anchors": [{"x_cm": 0, "y_cm": 0}, {"x_cm": 84, "y_cm": -89}, {"x_cm": 84, "y_cm": 97}],
 "expected": {"x_cm": 107, "y_cm": 41}, "tolerance_cm": 50, "samples": 15, "timeout_ms": 8000}
```

The locker's `--uwb-anchor-dev` options give the anchors' serial ports, in the order of `anchors`.

## Files

| File | What it does | In the library |
|---|---|---|
| `uwb_range.c/.h` | The ranging check and its plan reader. The radio is passed in. | yes |
| `uwb_locate.c/.h` | The position check, the trilateration and its plan reader. The radios are passed in. | yes |
| `uwb_range_device.c/.h` | Drives a Qorvo DWM3001CDK (DW3_QM33_SDK CLI firmware) over its USB serial port. | no, the example compiles it |

## Dependencies

Nothing to install. The user needs access to the serial port (`dialout` group). The board is found under `/dev/serial/by-id/usb-Nordic_Semiconductor_nRF52_USB_Product_*`, or given with `--uwb-dev`. See [UWB: serial access](../README.md#uwb-serial-access).

## Tests

`tests/uwb_range_test.c` and `tests/uwb_locate_test.c` run both roles with simulated radios.
