#ifndef SST_PHYSICAL_RSSI_CHECK_H
#define SST_PHYSICAL_RSSI_CHECK_H

#include <stdint.h>

#include "../../src/c_api.h"

/* Mutual RSSI proximity check over an authenticated SST session, used by the
 * PROXIMITY method WIFI_RSSI (BLE_RSSI uses ble_adv_rssi.h instead). Also reads
 * the optional response-time check of both RSSI methods from the plan. Each
 * side samples the RSSI of the direct Wi-Fi measurement link from its own
 * radio, judges its own median against Auth's threshold, and reports its
 * verdict to the peer over secure messages (informational: each side's result
 * covers only its own measurement).
 *
 * RSSI is signal strength, not a distance bound: an attacker who relays or
 * amplifies the link can make a far peer look near. Treat a PASS as "the
 * link looks close", never as proof of proximity on its own.
 *
 * Portable: the RSSI source is passed in, so this builds without the radio
 * libraries. */

#define RSSI_VERSION 1
#define RSSI_MIN_DBM_LIMIT (-127)
#define RSSI_MAX_DBM_LIMIT 20
#define RSSI_MAX_SAMPLES 1000
#define RSSI_MAX_INTERVAL_MS 1000

typedef struct {
    int min_rssi_dbm;     /* PASS when the median is at least this */
    unsigned samples;     /* RSSI reads per side, 1..RSSI_MAX_SAMPLES */
    unsigned interval_ms; /* between reads, 0..RSSI_MAX_INTERVAL_MS */
} rssi_config;

typedef struct {
    unsigned samples;       /* reads completed */
    double median_rssi_dbm; /* of this side's reads, if samples > 0 */
    int local_pass;
    int peer_reported; /* the peer's report arrived */
    int peer_reported_pass;
    int peer_median_rssi_dbm; /* rounded, as the peer reported it */
} rssi_result;

/* Reads one RSSI sample (dBm). @return 0, or -1 on failure. */
typedef int (*rssi_reader)(void* ctx, int8_t* rssi);

int rssi_config_valid(const rssi_config* config);
/* 1: PROXIMITY selects `method` (WIFI_RSSI; config filled);
 * 0: absent/not required or explicit DUMMY;
 * -1: malformed, missing required check, other method, invalid config. */
int rssi_plan_config(const char* plan, const char* method, rssi_config* config);

/* Optional authenticated response-time check that WIFI_RSSI and BLE_RSSI run
 * over their measurement link after the RSSI sampling (wifi_timing.h,
 * ble_timing.h). Auth sets it in the method's plan parameters:
 *
 *   "timing": {"mode": "measure" | "enforce", "rounds": 1..128,
 *              "recv_timeout_us": 1..60000000,
 *              "deadline_us": 1..recv_timeout_us}
 *
 * deadline_us is required for enforce and optional for measure. Without
 * "timing" the method is RSSI only. Both endpoints read the same plan, so they
 * always agree on the mode and the number of rounds. */
#define RSSI_TIMING_MODE_DISABLED 0
#define RSSI_TIMING_MODE_MEASURE 1
#define RSSI_TIMING_MODE_ENFORCE 2
#define RSSI_TIMING_MAX_ROUNDS 128
#define RSSI_TIMING_MAX_US 60000000L

typedef struct {
    int mode; /* RSSI_TIMING_MODE_* */
    unsigned rounds;
    uint64_t deadline_us; /* 0 when not given (measure only) */
    uint64_t recv_timeout_us;
} rssi_timing_config;

/* 1: PROXIMITY selects `method` (WIFI_RSSI or BLE_RSSI); config filled, with
 *    mode RSSI_TIMING_MODE_DISABLED when the plan has no "timing";
 * 0: absent/not required or explicit DUMMY;
 * -1: malformed, missing required check, other method, invalid timing. */
int rssi_timing_plan_config(const char* plan, const char* method,
                            rssi_timing_config* config);
/* Samples, judges and swaps reports over session (initiator reports first).
 * Bounds every read on session->sock with SO_RCVTIMEO, restored after.
 * @return 1 when this side's own check passes, 0 when it completed without
 * passing, -1 when it aborted (RSSI read, socket or protocol failure). */
int rssi_run(SST_session_ctx_t* session, const rssi_config* config,
             int initiator, rssi_reader read_rssi, void* reader_ctx,
             rssi_result* result);
#endif  // SST_PHYSICAL_RSSI_CHECK_H
