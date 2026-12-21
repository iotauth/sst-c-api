#ifndef SST_PHYSICAL_COOPERATIVE_CHECK_H
#define SST_PHYSICAL_COOPERATIVE_CHECK_H
#include <stdint.h>

#include "../../src/c_api.h"
#include "../uwb_com/uwb_locate.h"
#include "freshness.h"

// Runs, after the SST handshake, the cooperative check that Auth's plan selects
// for each requirement (PROXIMITY, POSITION_IN_REGION and
// SHARED_ACOUSTIC_ENVIRONMENT), with the device adapters this build has, and
// records each result as action-gate evidence. It is compiled by the example,
// not the library: which adapters exist depends on the HAVE_* build flags.

// Local settings of an endpoint: devices, and the measurement links the
// caller sets up before the check.
typedef struct {
    // NULL or a method id ("IR", "LIFI", "ULTRASOUND", "AMBIENT_AUDIO",
    // "BLE_RSSI", "WIFI_RSSI", "UWB", "UWB_POSITION", "QR"): when set,
    // cooperative_check_run fails unless Auth's plan selected it (DUMMY never
    // counts), and the run then stops, so a stale catalog cannot make an
    // intended hardware test appear successful. Never overrides Auth.
    const char* require_method;
    // ALSA devices: the ultrasound echo uses both, ambient audio the mic.
    const char* mic_device;
    const char* spk_device;
    const char* local_name;     // this entity's own name
    const char* expected_peer;  // initiator: the target it asked Auth for
    const char* uwb_device;     // UWB board's serial port, NULL: auto
    // UWB_POSITION only: the target's anchor boards, one serial port each, in
    // the same order as the plan's anchor coordinates. The requester uses just
    // uwb_device (its single tag).
    const char* uwb_anchor_devices[UWB_LOCATE_MAX_ANCHORS];
    int uwb_anchor_count;
    const char* wifi_iface;  // the Wi-Fi dongle's direct link
    // WIFI_RSSI only, set at run time (not from the plan): the measurement
    // Wi-Fi link's socket, separate from the handshake transport. The caller
    // brings the link up and establishes it (locker accepts, robot connects)
    // before the check. < 0 means no measurement link was set up.
    int wifi_measure_sock;
    // BLE_RSSI with the plan's response-time check (rssi_check.h, "timing"):
    // the local settings of its separate BLE LE L2CAP measurement link.
    unsigned ble_timing_psm;  // LE L2CAP PSM for the measurement link
    unsigned
        ble_timing_interval_units;  // requested conn interval, 1.25 ms units
    // BLE_RSSI only, set at run time (not from the plan): the BLE L2CAP
    // measurement link's socket, separate from the handshake/control transport.
    // The caller establishes it (locker accepts/advertises, robot connects to
    // the locker's bdaddr) before the check. < 0 means none was set up. The BLE
    // link being established is NOT by itself proximity or peer authentication;
    // only the authenticated timing exchange over it counts.
    int ble_measure_sock;
    uint16_t
        ble_timing_negotiated_units;  // negotiated conn interval; 0 unknown
} cooperative_options;

// Called after the handshake, over any transport; Auth's verificationPlan
// decides which cooperative requirements run. Each present requirement runs
// in a fixed order (PROXIMITY, POSITION_IN_REGION, SHARED_ACOUSTIC_ENVIRONMENT)
// that both endpoints share, and is recorded under its own id; a requirement
// is never substituted by another. The action gate separately enforces which
// of these this action requires and their freshness.
// @return 1 when every cooperative requirement that ran passed, 0 otherwise.
int cooperative_check_run(SST_session_ctx_t* session, int initiator,
                          const cooperative_options* opts,
                          action_evidence* evidence);

#endif  // SST_PHYSICAL_COOPERATIVE_CHECK_H
