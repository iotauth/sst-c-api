# Shared code for every method

This directory holds the code that every physical check uses: reading Auth's plan, gating the action, running the method Auth selected, and moving messages over the SST session. Two protocols that several methods share are here too. Everything except `cooperative_check.c` is portable and part of the `sst-physical` library.

| File | What it does | Used by |
|---|---|---|
| `plan_json.c/.h` | A bounded JSON reader for the verification plan. A field is looked up only in the object that owns it; duplicated keys, keys with escapes, too-deep plans and oversized plans are rejected. `plan_check()` finds a check and its selected method. | every method |
| `freshness.c/.h` | The action gate. An action starts only if every check in the plan's `requiredChecks` has passing evidence from the selected method, observed within the check's `freshness_ms`, under a session key that is still valid. `DUMMY` is never evidence. `freshness_local_check_fresh()` applies `freshness_ms` to a local check that an endpoint enforces itself. | the example, before each action |
| `cooperative_check.c/.h` | Runs, after the handshake, the method Auth selected for each cooperative check (`PROXIMITY`, `POSITION_IN_REGION`, `SHARED_ACOUSTIC_ENVIRONMENT`) with the device adapters the build has, and records the results as evidence. Not in the library: the example compiles it, because the adapters depend on its `HAVE_*` flags. | the example, on both sides |
| `hk.c/.h` | A mutual rapid-bit exchange in the style of Hancke and Kuhn: each side sends timed one-bit challenges, and the peer must answer with bits from registers derived from the session key. | `IR`, `LIFI` |
| `rssi_check.c/.h` | A mutual RSSI check: each side samples the link's RSSI, judges its own median against `min_rssi_dbm`, and reports its verdict to the peer. It also reads the optional `timing` settings of `WIFI_RSSI` and `BLE_RSSI`. | `WIFI_RSSI` (BLE uses `bluetooth_com/ble_adv_rssi.c`) |
| `session_ctl.c/.h` | Sends and reads whole control messages over the SST session, with bounded reads. | ultrasound echo, BLE RSSI, UWB |

## Plan fields read here

```json
{
  "requiredChecks": ["PROXIMITY"],
  "verificationPlan": {
    "PROXIMITY": {"topology": "MUTUAL", "freshness_ms": 30000,
      "selectedMethod": {"method": "IR", "parameters": {...}}}
  }
}
```

- `requiredChecks`: the checks the action gate requires.
- `freshness_ms`: how old a check's evidence may be when the action starts (1 to `FRESHNESS_MAX_MS`).
- `selectedMethod.method` and `parameters`: read by each method's `*_plan_config()` function.

All times are the endpoint's own `CLOCK_MONOTONIC`; no peer timestamp is used. Suspending the system between a check and its action is not supported.

## Tests

`tests/freshness_test.c`, `tests/hk_test.c` and `tests/rssi_check_test.c`. See [`../tests/README.md`](../tests/README.md).
