#ifndef SST_PHYSICAL_TEMP_SENSOR_H
#define SST_PHYSICAL_TEMP_SENSOR_H

// Target-local environment checks read from an ESP32 (MicroPython) that
// streams one line per second over USB serial, e.g. "TEMP=24.4 HUM=42"
// (thermistor on GPIO34, DHT11 on GPIO4). Auth provisions each check's
// threshold in the plan's verificationPlan but keeps it out of requiredChecks,
// so only the endpoint with the sensor (the locker) enforces it, right before
// its action. Each check also applies its own freshness_ms. Fails closed.
//
// `challenge` is the session key's plan and `dev` the ESP32's serial device.
// @return 1 pass (or the check is not in the plan), 0 fail or error.

// TEMPERATURE_CHECK -> THERMOMETER: min_temperature_celsius <= value
// [<= max_temperature_celsius, when the plan carries it].
int temp_sensor_verify_temperature(const char* challenge, const char* dev);

// HUMIDITY_CHECK -> HUMIDITY: min_humidity <= value
// [<= max_humidity, when the plan carries it].
int temp_sensor_verify_humidity(const char* challenge, const char* dev);

#endif  // SST_PHYSICAL_TEMP_SENSOR_H
