# Temperature and humidity: ESP32 sensor

Two local checks on the target, read from one ESP32:

- **`TEMPERATURE_CHECK` → `THERMOMETER`**
- **`HUMIDITY_CHECK` → `HUMIDITY`**

The ESP32 (MicroPython) streams one line per second over USB serial, such as `TEMP=24.4 HUM=42` (a thermistor on GPIO34 and a DHT11 on GPIO4). Auth puts each check's thresholds in the plan's `verificationPlan` but leaves it out of `requiredChecks`, so only the endpoint with the sensor (the locker) enforces it, right before its action. The check reads one value, passes only when it is within the plan's bounds, and also applies the check's own `freshness_ms`. A missing sensor, an `ERR` reading or a malformed plan fails the check.

Plan parameters (reference catalog):

```json
{"min_temperature_celsius": 18, "max_temperature_celsius": 30}
{"min_humidity": 30}
```

- `min_temperature_celsius`, `min_humidity`: the lowest passing value; required.
- `max_temperature_celsius`, `max_humidity`: the highest passing value; optional.

## Files

| File | What it does | In the library |
|---|---|---|
| `temp_sensor.c/.h` | Reads the ESP32's serial stream and runs both checks. | no, the example compiles it |

## Dependencies

Nothing to install. The locker reads `--temp-dev` (default `/dev/ttyUSB0`, 115200 baud), and the user needs to be in the `dialout` group. See [Temperature and humidity](../README.md#temperature-and-humidity-esp32-over-serial).

## Tests

There are no unit tests. `tests/check_install.sh --hw` reads one `TEMP=` line from the ESP32.
