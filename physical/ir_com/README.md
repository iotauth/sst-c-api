# IR: mutual HK and handshake transport

This directory has two uses of a 38 kHz IR link:

- **`PROXIMITY` → `IR`:** a mutual rapid-bit exchange in the style of Hancke and Kuhn (HK), run after the SST handshake.
- **`--comm_type ir`:** the SST handshake itself, sent over IR instead of TCP.

`--comm_type` only chooses the handshake transport, so the HK exchange also runs after a handshake over any other transport. Both endpoints need an IR transmitter and receiver. This is an HK-inspired mutual extension, not an implementation with a proved Hancke–Kuhn security bound.

## Mutual HK (`IR`)

The HK protocol and its plan reader are shared with LiFi in [`../physical_com/hk.c`](../physical_com/hk.c); this directory has the IR physical layer.

1. The SST handshake client (A) is always the initiator.
2. A sends an authenticated `HK_INIT`: the session key ID and a new 64-bit nonce A. The round count, threshold and delay are not sent: both sides read them from the same plan.
3. B checks the key ID against its own session key, makes nonce B, derives its response registers, and sends an authenticated `HK_READY` with nonce B. READY's tag also covers nonce A, so an old READY cannot be replayed against a new INIT.
4. A checks READY and prepares its registers and random challenges. It waits **2 ms** before its first challenge; B listens right after READY.
5. Each side sends N challenges. A response to a received challenge is followed by the side's own next challenge:

```text
A -> B : cA[0]
B -> A : rB[0], cB[0]
A -> B : rA[0], cA[1]
...
B -> A : rB[N-1], cB[N-1]
A -> B : rA[N-1]
```

The two bits are two pulse-width symbols, response first; the first and last messages have one bit. That is 4N bits overall and N scored responses per direction.

- Each prover has its own `R0`/`R1` registers, derived with HMAC-SHA256 from the session MAC key, both nonces and its direction. Fresh nonces make every run's registers different.
- Challenges and nonces come from OpenSSL `RAND_bytes`. Control MACs and register derivation use separate domains.
- A round succeeds only with the expected bit **and** `complete_rtt_us <= max_delay_us`. RTT runs from the software observation that the challenge was sent to the full decoding of the response bit, not just its leading edge.
- Each direction needs `ceil(rounds * threshold)` successes, for example 26/32, 52/64 or 103/128 at 0.8. There is no averaging between directions.
- A wrong or late bit fails its round. So does a glitch (an edge whose pulse was too short or too long): the receiver waits for the pulse to end, so the two sides stay in step.
- The run aborts on a missing bit (no edge in the window), a pulse that does not end within 10 ms (stuck line), a framing or MAC error, a timeout or an expired key. A retry is a new run with fresh nonces.

There is no completion exchange: each side's result is only its own measurement of the peer. One side can pass while the other fails, and each side gates its own action on its own result. An application that needs a jointly confirmed outcome must add that exchange itself.

Plan parameters (reference catalog):

```json
{"rounds": 128, "success_threshold": 0.8, "max_delay_us": 1300}
```

- `rounds`: 32, 64 or 128.
- `success_threshold`: in (0, 1], with at most six decimal places.
- `max_delay_us`: the RTT limit for a successful round, 1 to 1000000.

Auth checks the same ranges. The requester and the target each need both IR capabilities (sensor and actuator).

## Physical layer and timing

- Pins are BCM TX 27 / RX 14, with an active-low receiver and a carrier of about 38 kHz.
- A bit is a 300 or 600 µs burst (rounded to whole carrier cycles), decoded with a 450 µs split; received widths of 150 to 900 µs are accepted.
- There is no sleep before a response. A **50 ms receiver recovery gap** separates a response from the next challenge, outside the measured interval. Logs are written only after the exchange.
- `HK_INIT`, `HK_READY` and the SST handshake use the IR byte framing, with 25 ms between bits (`IR_INTER_BIT_GAP_US`), the shortest that completed full handshakes reliably. At that rate INIT (49 bytes) takes about 10 s and READY (41 bytes) about 8.4 s.

The 1300 µs catalog limit is a starting value, not a calibrated bound. Linux scheduling and GPIO polling add jitter, including in the observed end of transmission, and there is no hardware timestamping or room-scale distance bound. The honest latency distribution, and which relay delays are rejected, must be measured on the target hardware. A higher noise tolerance rejects fewer honest devices but also accepts more attacks: 0.8 is a demo choice, not a security recommendation. The original HK `(3/4)^N` bound does not carry over to this mutual, error-tolerant variant without analysis.

## Files

| File | What it does | In the library |
|---|---|---|
| `ir_sst_handshake.c/.h` | The pigpio IR layer, the byte framing, the SST handshake over IR, and the HK adapter `ir_hk_run_gpio()`. | no, the example compiles it |
| `../physical_com/hk.c/.h` | The HK protocol and its plan reader, shared with LiFi (`HK_IR`). | yes |

## Dependencies

pigpio, built from source, on a Raspberry Pi 4 or earlier; see [IR and LiFi: pigpio](../README.md#ir-and-lifi-pigpio). CMake compiles the IR adapter when it finds pigpio; a build without it rejects an IR plan.

`robot` and `locker` must run as root when the plan selects IR, even with `--comm_type tcp`. `--require-ir-hk` makes any other selected `PROXIMITY` method fail, so a catalog that does not select IR cannot make an IR test look successful:

```bash
sudo ./locker ../locker.config --comm_type tcp --require-ir-hk   # locker, from examples/physical_presence/build
sudo ./robot  ../robot.config  --comm_type tcp --require-ir-hk   # robot
```

## Tests

`tests/hk_test.c` runs both roles through a simulated link with virtual timestamps, for IR and LiFi. It covers every round count, threshold boundaries in both directions (including only one side crossing it), late but correct responses, timer wrap, key and key-ID mismatches, expired keys, tampered and replayed INIT/READY, and malformed plans. It checks the protocol logic, not GPIO timing or relay resistance.
