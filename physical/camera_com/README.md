# Camera: person detection

**`HUMAN_PRESENCE` → `CAMERA_PERSON`** is a local check: the requester takes one camera frame and runs a person detector on it. The robot example uses it as a safety check, so its action may proceed only when **no** person is detected.

The detector is the Python tool [`human_presence/`](human_presence/README.md) (OpenCV, MobileNet-SSD). It prints one line, `PERSON present=<0|1> count=<n> confidence=<max>`, which the robot reads.

Plan parameters (reference catalog):

```json
{"min_confidence": "0.5"}
```

`min_confidence` is the lowest detection score counted as a person, in (0, 1].

A covered lens, or a dark or badly exposed frame, also reads as no person, so the check passes. Keep the camera's view clear and lit.

## Files

| File | What it does |
|---|---|
| `human_presence/` | The detector, run as `python3 -m human_presence --capture`. See its [README](human_presence/README.md) for setup and the model download. |

The C side of the check is in [`examples/physical_presence/robot.c`](../../examples/physical_presence/robot.c).

## Dependencies

`python3-opencv`, `rpicam-apps` and the MobileNet-SSD model files. The robot runs `python3 -m human_presence`, so this directory must be on `PYTHONPATH`; set `HUMAN_PRESENCE_CMD` to run it another way. See [Human presence](../README.md#human-presence-opencv-and-the-model).

## Tests

There are no unit tests. `tests/check_install.sh` runs the detector on a blank image as a smoke test, and with `--hw` on one camera frame.
