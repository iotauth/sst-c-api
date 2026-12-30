# LiFi: mutual HK and handshake transport

The visible-light counterpart of [`../ir_com`](../ir_com/README.md). An LED on one side and a TEMT6000 phototransistor on the other carry:

- **`PROXIMITY` → `LIFI`:** the same mutual HK exchange as IR, run after the SST handshake.
- **`--comm_type lifi`:** the SST handshake itself, sent over light instead of TCP.

`--comm_type` only chooses the handshake transport, so the HK exchange also runs after a handshake over any other transport. Both endpoints need an LED and a sensor. Like the IR version, this is HK-inspired, not an implementation with a proved Hancke–Kuhn bound.

## Mutual HK (`LIFI`)

The protocol is the one in the [IR README](../ir_com/README.md#mutual-hk-ir), shared in [`../physical_com/hk.c`](../physical_com/hk.c) as the `HK_LIFI` medium: authenticated `HK_INIT` and `HK_READY`, then N rounds of response-then-challenge, scored per direction, with no completion exchange. A round needs the expected bit and `complete_rtt_us <= max_delay_us`; each direction needs `ceil(rounds * threshold)` successes.

The register derivation uses the domain `LHK-REG1` (IR: `IHK-REG1`), so the two media never derive the same registers, even under the same key and nonces.

Plan parameters (reference catalog), with the same ranges as IR:

```json
{"rounds": 128, "success_threshold": 0.8, "max_delay_us": 2000}
```

The reference catalog lists `LIFI` second under `PROXIMITY`, after `IR`, so LiFi is chosen when both endpoints have LiFi but not IR. The requester and the target each need both LiFi capabilities (sensor and actuator).

`max_delay_us` is larger than IR's because of what RTT means here. Light covers a metre and back in 6.7 ns, below the 1 µs tick, so RTT is the sensor's rise time, the responder's software latency and jitter: a latency budget, not metres. `complete_rtt_us` runs to the end of the response symbol, so it includes that symbol's received width (about 420 or 1020 µs), and a long-bit response completes about 1300 µs after the challenge. IR's 1300 µs would reject every honest long-bit response. Everything in the IR README about jitter, missing hardware timestamps and the 0.8 threshold applies here too.

## Physical layer and timing

The LED is on at idle (mark), and a symbol is a dark interval. The TEMT6000 is non-inverting, so the sensor GPIO reads 0 during a pulse. There is no carrier and no demodulating receiver. Compared with IR, this changes three things:

- **The line is at mark only while the peer's LED is lit.** Dark for longer than any symbol (`LIFI_LINE_LOST_US`, 10 ms) means the peer is off, misaligned or too dim, not a frame. The receiver logs that once, drops any partial frame, and waits for the light to return; it does not fail. During the timed HK rounds, a lost line aborts the run. Both sides keep their LED lit across every phase (`lifi_deinit()` leaves it on, and `lifi_init()` sets the level before the mode), so the peer never sees a false symbol between the handshake and HK.
- **Received symbols are narrower than sent ones.** The sensor falls slower than it rises, so every dark symbol arrives about 180 µs narrower: 600 µs as about 420 µs, and 1200 µs as about 1020 µs. IR's 300/600 µs symbols would both decode as 0, so LiFi uses 600/1200 µs symbols, a 900 µs decode split, a 300 µs glitch floor, and a 2000 µs sync marker with a 1500 µs sync threshold.
- **There is no AGC.** The settle gap between bits in the byte framing only has to cover the sensor's recovery, so it is 5 ms (`LIFI_INTER_BIT_GAP_US`), far below IR's 25 ms. The pause between HK bits (`HK_LIFI.inter_bit_us`) is 50 ms; no shorter pause has been validated.

The byte framing (`lifi_tx_buf` / `lifi_rx_buf`) is the same frame as IR's: a sync marker, a 1-byte length, then the payload, 8 pulse-width bits per byte, MSB first, up to 255 bytes. At about 6 ms per bit, a 49-byte INIT takes about 2.4 s and an 80-byte handshake message about 4 s (IR: about 10 s and 16 s). Timeouts: 15 s for handshake messages 2 and 3, 60 s for the HK controls, and 1.1 s for an HK bit's leading edge.

Symbols are one-shot pigpio waves (dark for the width, then lit again), like the IR bursts, so the widths are DMA-timed and the end of transmission used by RTT (`gpioWaveTxBusy()` clearing) is defined as for IR.

Ambient light matters. The sensor feeds a bare GPIO input, so the Pi's logic threshold is the comparator: a bright room pins the input high (pulses are invisible), and a dim or misaligned LED leaves it low. The handshake prints the idle sensor level first. Light from a side's own LED reaching its own sensor is not handled: the intended setup is a Z across a wall, one LED-to-sensor pair per side.

### Wiring

Pins and polarity are set at run time with `--lifi-tx-gpio`, `--lifi-rx-gpio` and `--lifi-led-active-low`, which `robot` and `locker` pass to `lifi_configure()`.

- The defaults are BCM TX 23 / RX 22, with the LED active high.
- The reference wiring, on both the robot and the locker: LED on pin 16 (GPIO23), sensor S on pin 15 (GPIO22), and V on pin 17 (3.3 V).
- A KS0032 LED module (R to GND, V from the GPIO) is active high; a KS0016 between its + rail and S is active low.
- The sensor pin uses no internal pull; the module has its own 10k load.

## Files

| File | What it does | In the library |
|---|---|---|
| `lifi_sst_handshake.c/.h` | The pigpio LiFi layer, the byte framing, the SST handshake over light, the HK adapter `lifi_hk_run_gpio()`, and the run-time wiring. IR counterpart: `ir_sst_handshake.c/.h`. | no, the example compiles it |
| `../physical_com/hk.c/.h` | The HK protocol and its plan reader, shared with IR (`HK_LIFI`). | yes |

## Dependencies

pigpio, built from source, on a Raspberry Pi 4 or earlier; see [IR and LiFi: pigpio](../README.md#ir-and-lifi-pigpio). CMake compiles the IR and LiFi adapters when it finds pigpio.

`robot` and `locker` must run as root when the plan selects LiFi, even with `--comm_type tcp`. `--require-lifi-hk` makes any other selected `PROXIMITY` method fail. Start the locker first; it reports a dark sensor and waits for the robot's LED rather than failing:

```bash
sudo ./locker ../locker.config --comm_type lifi --require-lifi-hk   # locker, from examples/physical_presence/build
sudo ./robot  ../robot.config  --comm_type lifi --require-lifi-hk   # robot
```

## Tests

`tests/hk_test.c` runs both roles through a simulated link with virtual timestamps, once per medium, with the same cases as for IR. It also runs IR against LiFi to show that the labels keep the registers apart. It checks the protocol logic, not GPIO timing or relay resistance.
