# Ultrasound: keyed echo and handshake transport

This directory has two separate uses of sound:

- **`PROXIMITY` → `ULTRASOUND`:** a keyed acoustic echo with a response deadline, run after the SST handshake.
- **`--comm_type ultrasound`:** the SST handshake itself, sent over sound with ggwave instead of TCP.

Both use 48 kHz mono 16-bit PCM and ggwave's `ULTRASOUND_FAST` protocol, shifted to start at about 10.5 kHz, so the sound is audible despite the protocol's name.

## Keyed echo (`ULTRASOUND`)

Each direction runs once; the requester verifies first:
1. The verifier sends a fresh 16-byte nonce over the authenticated SST session.
2. The prover plays a session-bound MAC over its speaker: version (1 byte), direction (1 byte), tag (16 bytes).
3. The verifier times from sending the nonce to decoding the response on its own clock, and checks the tag.

A direction passes only with the right tag within `max_response_us`.

Plan parameters (reference catalog):

```json
{"max_response_us": 2500000, "response_timeout_ms": 5000}
```

- `max_response_us`: the deadline for a passing response.
- `response_timeout_ms`: how long the verifier listens before giving up.

## Files

| File | What it does | In the library |
|---|---|---|
| `ultrasonic_echo.c/.h` | The echo protocol and its plan reader. The audio side is passed in, so it builds and is tested without a sound card. | yes |
| `ultrasonic_echo_device.c/.h` | The audio side on ALSA and ggwave (Linux only). | no, the example compiles it |
| `ggwave_sst_handshake.c/.h` | The SST handshake over ggwave. The returned session has no socket, so later secure messages cannot use it. | no, the example compiles it |

## Dependencies

ALSA and ggwave. ggwave is cloned into `ultrasonic_com/ggwave` and built from that tree; see [Ultrasound: ALSA and ggwave](../README.md#ultrasound-alsa-and-ggwave). The example's `--mic` and `--spk` choose the sound cards.

## Tests

`tests/ultrasonic_echo_test.c` runs both roles with a simulated audio link.
