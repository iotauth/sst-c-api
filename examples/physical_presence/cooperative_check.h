#ifndef PHYSICAL_PRESENCE_COOPERATIVE_CHECK_H
#define PHYSICAL_PRESENCE_COOPERATIVE_CHECK_H
#include <string.h>

#include "../../physical/ambient_audio_com/ambient_audio.h"
#include "../../physical/bluetooth_com/ble_adv_rssi.h"
#include "../../physical/bluetooth_com/ble_timing.h"
#include "../../physical/bluetooth_com/bt_link.h"
#include "../../physical/physical_com/freshness.h"
#include "../../physical/physical_com/hk.h"
#include "../../physical/physical_com/plan_json.h"
#include "../../physical/physical_com/rssi_check.h"
#include "../../physical/physical_com/session_ctl.h"
#include "../../physical/ultrasonic_com/ultrasonic_echo.h"
#include "../../physical/uwb_com/uwb_cli_dev.h"
#include "../../physical/uwb_com/uwb_locate.h"
#include "../../physical/wifi_com/wifi_rssi.h"
#include "../../physical/wifi_com/wifi_timing.h"
#include "qr_io.h"
#ifdef HAVE_BT_TRANSPORT
#include "../../physical/bluetooth_com/bt_adv_radio.h"
#endif
#ifdef HAVE_IR_TRANSPORT
#include "../../physical/ir_com/ir_sst_handshake.h"
#endif
#ifdef HAVE_LIFI_TRANSPORT
#include "../../physical/lifi_com/lifi_sst_handshake.h"
#endif
#ifdef HAVE_GGWAVE_TRANSPORT
#include "../../physical/ultrasonic_com/ultrasonic_audio.h"
#endif
#ifdef HAVE_AMBIENT_AUDIO
#include "../../physical/ambient_audio_com/ambient_audio_device.h"
#endif

typedef struct {
    /* NULL or a method id ("IR", "LIFI", "ULTRASOUND", "AMBIENT_AUDIO",
     * "BLE_RSSI", "WIFI_RSSI", "UWB", "UWB_POSITION", "QR"): when set,
     * verify_cooperative fails unless Auth's plan selected it (DUMMY never
     * counts), and the run then stops, so a stale catalog cannot make an
     * intended hardware test appear successful. Never overrides Auth. */
    const char* require_method;
    const char* mic_device; /* ALSA devices for the ultrasound echo */
    const char* spk_device;
    const char* local_name;    /* this entity's own name */
    const char* expected_peer; /* initiator: the target it asked Auth for */
    const char* uwb_device;    /* UWB board's serial port, NULL: auto */
    /* UWB_POSITION only: the target's anchor boards, one serial port each, in
     * the same order as the plan's anchor coordinates. The requester uses just
     * uwb_device (its single tag). */
    const char* uwb_anchor_devices[UWB_LOCATE_MAX_ANCHORS];
    int uwb_anchor_count;
    const char* wifi_iface; /* the Wi-Fi dongle's direct link */
    /* WIFI_RSSI only, set at run time (not from the plan): the measurement
     * Wi-Fi link's socket, separate from the handshake transport. The caller
     * brings the link up and establishes it (locker accepts, robot connects)
     * before the check. < 0 means no measurement link was set up. */
    int wifi_measure_sock;
    /* BLE_RSSI with the plan's response-time check (rssi_check.h, "timing"):
     * the local settings of its separate BLE LE L2CAP measurement link. */
    unsigned ble_timing_psm; /* LE L2CAP PSM for the measurement link */
    unsigned
        ble_timing_interval_units; /* requested conn interval, 1.25 ms units */
    /* BLE_RSSI only, set at run time (not from the plan): the BLE L2CAP
     * measurement link's socket, separate from the handshake/control transport.
     * The caller establishes it (locker accepts/advertises, robot connects to
     * the locker's bdaddr) before the check. < 0 means none was set up. The BLE
     * link being established is NOT by itself proximity or peer authentication;
     * only the authenticated timing exchange over it counts. */
    int ble_measure_sock;
    uint16_t
        ble_timing_negotiated_units; /* negotiated conn interval; 0 unknown */
} cooperative_options;

/* One cooperative method's settings, as read from Auth's plan. */
typedef union {
    hk_config hk;
    struct {
        ultrasonic_echo_config config;
        ultrasonic_echo_identity identity;
    } echo;
    struct {
        ambient_audio_config config;
        ambient_audio_identity identity;
    } ambient;
    struct {
        rssi_config rssi;
        rssi_timing_config timing;
    } wifi; /* WIFI_RSSI */
    struct {
        ble_adv_rssi_config rssi;
        rssi_timing_config timing;
    } ble;
    uwb_range_config uwb;
    uwb_locate_config locate; /* UWB_POSITION */
    struct {
        unsigned timeout_ms; /* how long the robot waits for the challenge */
    } qr;
} cooperative_config;

static const char* run_result_name(int rc) {
    return rc == 1 ? "PASS" : rc == 0 ? "FAIL" : "ABORT";
}

static const char* peer_report_name(int reported, int pass) {
    return !reported ? "NONE" : pass ? "PASS" : "FAIL";
}

/* A method's run result (1 pass, 0 completed without passing, -1 aborted)
 * and its own observation interval, as freshness evidence. A lower bound of
 * 0 means it was never taken, so the observation time is unknown. */
static void set_evidence(physical_evidence* ev, int rc,
                         uint64_t observed_not_before_us,
                         uint64_t collection_completed_us) {
    ev->complete = rc >= 0;
    ev->local_pass = rc == 1;
    ev->observation_time_known =
        observed_not_before_us != 0 && collection_completed_us != 0;
    ev->observed_not_before_us = observed_not_before_us;
    ev->collection_completed_us = collection_completed_us;
}

/* IR and LiFi: the shared timed bit exchange over each medium's GPIOs. */
static int verify_hk(SST_session_ctx_t* session, int initiator,
                     const hk_medium* medium, const hk_config* c,
                     physical_evidence* ev) {
    unsigned required = hk_required(c);
    SST_print_log(
        "%s HK: role=%s rounds=%u required=%u threshold=%.6f max_delay_us=%u",
        medium->method, initiator ? "initiator" : "responder", c->rounds,
        required, c->threshold_ppm / 1000000.0, c->max_delay_us);
    int (*run_gpio)(const session_key_t*, const hk_config*, int, hk_result*) =
        NULL;
#ifdef HAVE_IR_TRANSPORT
    if (medium == &HK_IR) run_gpio = ir_hk_run_gpio;
#endif
#ifdef HAVE_LIFI_TRANSPORT
    if (medium == &HK_LIFI) run_gpio = lifi_hk_run_gpio;
#endif
    if (!run_gpio) {
        SST_print_error(
            "Auth requires %s HK, but this build has no pigpio support.",
            medium->name);
        return -1;
    }
    hk_result r = {0};
    int rc = run_gpio(&session->s_key, c, initiator, &r);
    /* Print only after the complete exchange, never inside timed rounds. */
    for (unsigned i = 0; i < r.completed; ++i) {
        SST_print_log("%s HK round=%u correct=%u complete_rtt_us=%u timely=%u",
                      medium->method, i + 1, r.correct[i], r.rtt_us[i],
                      r.rtt_us[i] <= c->max_delay_us);
    }
    SST_print_log("%s HK: successes=%u/%u required=%u local=%s result=%s",
                  medium->method, r.successes, c->rounds, required,
                  r.local_pass ? "PASS" : "FAIL", run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    return rc;
}

/* Auth's plan names both parties; each side checks that against what it
 * already knows before binding its MACs to those names. */
static int verify_ultrasound_echo(SST_session_ctx_t* session, int initiator,
                                  const cooperative_options* o,
                                  const ultrasonic_echo_config* c,
                                  const ultrasonic_echo_identity* id,
                                  physical_evidence* ev) {
    int names_ok = initiator ? !strcmp(id->requester, o->local_name) &&
                                   o->expected_peer &&
                                   !strcmp(id->target, o->expected_peer)
                             : !strcmp(id->target, o->local_name);
    if (!names_ok) {
        SST_print_error(
            "Ultrasound echo: Auth plan names requester=%s target=%s, which "
            "doesn't match this %s (%s).",
            id->requester, id->target, initiator ? "requester" : "target",
            o->local_name);
        return -1;
    }
    SST_print_log(
        "ULTRASOUND ECHO: role=%s requester=%s target=%s max_response_us=%u "
        "response_timeout_ms=%u mic=%s spk=%s",
        initiator ? "initiator" : "responder", id->requester, id->target,
        c->max_response_us, c->response_timeout_ms, o->mic_device,
        o->spk_device);
#ifdef HAVE_GGWAVE_TRANSPORT
    if (session->sock < 0) {
        SST_print_error(
            "Ultrasound echo needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    /* Opened before the INIT/READY exchange, outside any timed window. */
    ultrasonic_audio* audio =
        ultrasonic_audio_open(o->mic_device, o->spk_device);
    if (!audio) return -1;
    ultrasonic_echo_audio io;
    ultrasonic_audio_bind(audio, &io);
    ultrasonic_echo_result r;
    int rc = ultrasonic_echo_run(session, c, initiator, &io, &r);
    ultrasonic_audio_close(audio);
    /* Print only after the complete exchange, never inside timed windows. */
    SST_print_log(
        "ULTRASOUND ECHO: verified direction=%u (%s) decoded=%d "
        "response_valid=%d elapsed_us=%llu max_response_us=%u timely=%d "
        "verified_at_us=%llu failure=%s",
        r.direction,
        r.direction == ULTRASONIC_ECHO_DIR_REQUESTER_VERIFIES
            ? "requester verifies target"
        : r.direction == ULTRASONIC_ECHO_DIR_TARGET_VERIFIES
            ? "target verifies requester"
            : "none",
        r.decoded, r.response_valid, (unsigned long long)r.elapsed_us,
        c->max_response_us, r.timing_accepted,
        (unsigned long long)r.verified_at_us,
        ultrasonic_echo_failure_name(r.failure));
    SST_print_log("ULTRASOUND ECHO: local=%s peer_reported=%s result=%s",
                  r.local_pass ? "PASS" : "FAIL",
                  r.peer_reported_pass ? "PASS" : "FAIL", run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    return rc;
#else
    (void)session;
    (void)ev;
    SST_print_error(
        "Auth requires the ultrasound echo, but this build has no "
        "ggwave/ALSA support.");
    return -1;
#endif
}

/* Sound-Proof-inspired passive co-location: both sides record the same
 * wall-clock window, exchange recordings over the session, and each compares
 * its own against the peer's with the Python ambient_audio tool. */
static int verify_ambient_audio(SST_session_ctx_t* session, int initiator,
                                const cooperative_options* o,
                                const ambient_audio_config* c,
                                const ambient_audio_identity* id,
                                physical_evidence* ev) {
    int names_ok = initiator ? !strcmp(id->requester, o->local_name) &&
                                   o->expected_peer &&
                                   !strcmp(id->target, o->expected_peer)
                             : !strcmp(id->target, o->local_name);
    if (!names_ok) {
        SST_print_error(
            "Ambient audio: Auth plan names requester=%s target=%s, which "
            "doesn't match this %s (%s).",
            id->requester, id->target, initiator ? "requester" : "target",
            o->local_name);
        return -1;
    }
    SST_print_log(
        "AMBIENT AUDIO: role=%s requester=%s target=%s recording_ms=%u "
        "threshold_milli=%u max_lag_ms=%u min_power_dbfs=%d mic=%s",
        initiator ? "initiator" : "responder", id->requester, id->target,
        c->recording_ms, c->similarity_threshold_milli, c->max_lag_ms,
        c->min_power_dbfs, o->mic_device);
#ifdef HAVE_AMBIENT_AUDIO
    if (session->sock < 0) {
        SST_print_error(
            "Ambient audio needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    ambient_audio_device* dev = ambient_audio_device_open(o->mic_device);
    if (!dev) return -1;
    ambient_audio_io io;
    ambient_audio_device_bind(dev, &io);
    ambient_audio_result r;
    int rc = ambient_audio_run(session, c, initiator, &io, &r);
    ambient_audio_device_close(dev);
    SST_print_log(
        "AMBIENT AUDIO: similarity_milli=%d inputs_valid=%d accepted=%d "
        "local_power_dbfs=%d peer_power_dbfs=%d failure=%s",
        r.similarity_milli, r.inputs_valid, r.accepted, r.local_power_dbfs,
        r.peer_power_dbfs, ambient_audio_failure_name(r.failure));
    SST_print_log("AMBIENT AUDIO: local=%s result=%s",
                  r.local_pass ? "PASS" : "FAIL", run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    return rc;
#else
    (void)session;
    (void)ev;
    SST_print_error(
        "Auth requires ambient audio, but this build has no ALSA support.");
    return -1;
#endif
}

/* The Wi-Fi peer, as wifi_fresh_sampler's radio. */
typedef struct {
    const char* iface;
    char peer_ip[16];
} wifi_peer;
static int read_wifi_station(void* ctx, wifi_station_info* out) {
    return wifi_station_read(((const wifi_peer*)ctx)->iface, out);
}
static int probe_wifi_peer(void* ctx) {
    const wifi_peer* p = ctx;
    return wifi_probe_peer(p->iface, p->peer_ip);
}
static int read_fresh_wifi_rssi(void* sampler, int8_t* rssi) {
    return wifi_fresh_sample(sampler, rssi);
}

/* Runs the mutual RSSI exchange (rssi_check.h) over samples from this side's
 * own radio. `name` is the log prefix (e.g. "WIFI RSSI").
 * `observed_not_before_us` precedes every sampled frame, or is 0 when the
 * reader cannot tell: then the evidence has no known observation time and a
 * strict freshness gate denies it, even when the RSSI check itself passed. */
static int run_rssi_check(SST_session_ctx_t* session, int initiator,
                          const char* name, const rssi_config* c,
                          rssi_reader read, void* reader_ctx,
                          uint64_t observed_not_before_us,
                          physical_evidence* ev, rssi_result* out) {
    rssi_result r;
    int rc = rssi_run(session, c, initiator, read, reader_ctx, &r);
    *out = r;
    uint64_t done_us = 0;
    freshness_now_us(&done_us);
    set_evidence(ev, rc, observed_not_before_us, done_us);
    SST_print_log(
        "%s: samples=%u median_rssi_dbm=%.1f min_rssi_dbm=%d local=%s", name,
        r.samples, r.median_rssi_dbm, c->min_rssi_dbm,
        r.local_pass ? "PASS" : "FAIL");
    SST_print_log("%s: peer_median_rssi_dbm=%d peer_reported=%s result=%s",
                  name, r.peer_median_rssi_dbm,
                  peer_report_name(r.peer_reported, r.peer_reported_pass),
                  run_result_name(rc));
    if (!observed_not_before_us) {
        SST_print_log(
            "%s: observation time of the cached RSSI is unknown; a strict "
            "freshness gate will not accept it.",
            name);
    }
    return rc;
}

static void log_rssi_role(const char* name, int initiator,
                          const rssi_config* c) {
    SST_print_log("%s: role=%s min_rssi_dbm=%d samples=%u interval_ms=%u", name,
                  initiator ? "initiator" : "responder", c->min_rssi_dbm,
                  c->samples, c->interval_ms);
}

/* BLE RSSI from advertising packets that answer a fresh challenge over this
 * session (ble_adv_rssi.h): each sample is a packet the peer sent after this
 * side's challenge, so the challenge time bounds every observation. Uses
 * this host's controller next to the session's own BLE connection. */
static int verify_ble_rssi(SST_session_ctx_t* session, int initiator,
                           const cooperative_options* o,
                           const ble_adv_rssi_config* c,
                           const rssi_timing_config* t, physical_evidence* ev) {
    SST_print_log(
        "BLE RSSI: role=%s min_rssi_dbm=%d samples=%u timeout_ms=%u "
        "(advertising challenge)",
        initiator ? "initiator" : "responder", c->min_rssi_dbm, c->samples,
        c->timeout_ms);
#ifdef HAVE_BT_TRANSPORT
    if (session->sock < 0) {
        SST_print_error(
            "BLE RSSI needs a socket-backed SST session; use --comm_type "
            "bluetooth.");
        return -1;
    }
    bt_adv_radio* bt = bt_adv_radio_open();
    if (!bt) return -1;
    ble_adv_radio radio;
    bt_adv_radio_bind(bt, &radio);
    ble_adv_rssi_result r;
    int rc = ble_adv_rssi_run(session, c, initiator, &radio, &r);
    bt_adv_radio_close(bt);
    SST_print_log(
        "BLE RSSI: samples=%u/%u median_rssi_dbm=%.1f min_rssi_dbm=%d local=%s",
        r.samples, c->samples, r.median_rssi_dbm, c->min_rssi_dbm,
        r.local_pass ? "PASS" : "FAIL");
    SST_print_log(
        "BLE RSSI: peer_median_rssi_dbm=%d peer_reported=%s result=%s",
        r.peer_median_rssi_dbm,
        peer_report_name(r.peer_reported, r.peer_reported_pass),
        run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    /* Optional authenticated response-time check over a separate BLE LE L2CAP
     * measurement link, added after the advertising-RSSI sampling. In enforce
     * mode it is ANDed with the RSSI outcome; in measure mode it is recorded
     * only. The measurement link is established by the caller and is
     * independent of the handshake/control transport, so a relay bridging the
     * BLE link adds its forwarding delay here. The RSSI observation window is
     * kept as-is: the timing ran after it and must not make the RSSI look more
     * recent. */
    ble_timing_result tr;
    memset(&tr, 0, sizeof(tr));
    int trc = 1; /* disabled: no timing constraint on the verdict */
    if (t->mode != RSSI_TIMING_MODE_DISABLED) {
        int enforce = t->mode == RSSI_TIMING_MODE_ENFORCE;
        if (o->ble_measure_sock < 0) {
            SST_print_error(
                "BLE RSSI: timing is required but no BLE measurement link was "
                "established; refusing (no silent RSSI-only fallback).");
            set_evidence(ev, -1, r.observed_not_before_us,
                         r.collection_completed_us);
            return -1;
        }
        ble_timing_config tc = {
            enforce ? BLE_TIMING_MODE_ENFORCE : BLE_TIMING_MODE_MEASURE,
            t->rounds, t->deadline_us, t->recv_timeout_us};
        trc = ble_timing_run(o->ble_measure_sock, &session->s_key, initiator,
                             initiator ? "initiator" : "responder", &tc, &tr);
        SST_print_log(
            "BLE TIMING: mode=%s rounds=%u valid=%u within_deadline=%u "
            "median_rtt_us=%llu deadline_us=%llu negotiated_interval_units=%u "
            "local=%s result=%s",
            enforce ? "enforce" : "measure", t->rounds, tr.valid,
            tr.within_deadline, (unsigned long long)tr.median_rtt_us,
            (unsigned long long)t->deadline_us, o->ble_timing_negotiated_units,
            tr.local_pass ? "PASS" : "FAIL", run_result_name(trc));
        if (enforce) {
            int combined = (rc < 0 || trc < 0)     ? -1
                           : (rc == 1 && trc == 1) ? 1
                                                   : 0;
            set_evidence(ev, combined, r.observed_not_before_us,
                         r.collection_completed_us);
            rc = combined;
        }
    }
    return rc;
#else
    (void)session;
    (void)o;
    (void)t;
    (void)ev;
    SST_print_error(
        "Auth requires the BLE RSSI check, but this build has no BlueZ "
        "support.");
    return -1;
#endif
}

/* Samples the RSSI of the dedicated Wi-Fi measurement link: its socket must
 * run over the dongle (o->wifi_iface), or its RSSI says nothing about the
 * authenticated peer. The driver's RSSI is a cached value, so every
 * sample comes from wifi_fresh_sampler: only RSSI of frames the peer sent
 * after the sampler began, which makes that start the observation time's
 * lower bound. */
static int verify_wifi_rssi(SST_session_ctx_t* session, int initiator,
                            const cooperative_options* o, const rssi_config* c,
                            const rssi_timing_config* t,
                            physical_evidence* ev) {
    log_rssi_role("WIFI RSSI", initiator, c);
    /* Proximity is measured on the dedicated Wi-Fi measurement link, which is
     * independent of the handshake transport (the handshake may have run over
     * TCP on another interface). The caller brought the link up and
     * established this socket (locker accepted, robot connected). */
    if (o->wifi_measure_sock < 0) {
        SST_print_error(
            "WIFI RSSI needs the measurement Wi-Fi link; none was set up.");
        return -1;
    }
    char miface[32];
    wifi_peer peer = {o->wifi_iface, {0}};
    if (wifi_rssi_socket_iface(o->wifi_measure_sock, miface, sizeof(miface)) ||
        strcmp(miface, o->wifi_iface) ||
        wifi_rssi_socket_peer(o->wifi_measure_sock, peer.peer_ip,
                              sizeof(peer.peer_ip))) {
        SST_print_error(
            "WIFI RSSI: the measurement socket is not on the %s link.",
            o->wifi_iface);
        return -1;
    }
    /* Make the two channels distinguishable in the logs. */
    char hiface[32] = "n/a", hpeer[16] = "n/a", mlocal[16] = "n/a";
    if (session->sock >= 0) {
        wifi_rssi_socket_iface(session->sock, hiface, sizeof(hiface));
        wifi_rssi_socket_peer(session->sock, hpeer, sizeof(hpeer));
    }
    wifi_iface_ipv4(o->wifi_iface, mlocal, sizeof(mlocal));
    SST_print_log(
        "WIFI RSSI: channels: handshake_interface=%s handshake_peer=%s "
        "measurement_interface=%s measurement_local=%s measurement_peer=%s",
        hiface, hpeer, miface, mlocal, peer.peer_ip);
    wifi_fresh_sampler sampler = {&peer, read_wifi_station, probe_wifi_peer, 0,
                                  0};
    uint64_t observed_not_before_us;
    if (freshness_now_us(&observed_not_before_us) ||
        wifi_fresh_begin(&sampler)) {
        SST_print_error("WIFI RSSI: could not read the peer's link state.");
        return -1;
    }
    rssi_result r;
    /* RSSI medians are exchanged over the existing SST session (its control
     * channel); the sampling and the timing responses below are on the
     * measurement link. */
    int rc =
        run_rssi_check(session, initiator, "WIFI RSSI", c, read_fresh_wifi_rssi,
                       &sampler, observed_not_before_us, ev, &r);
    /* Optional authenticated response-time check over the measurement Wi-Fi
     * link; in enforce mode it is ANDed with the RSSI outcome. */
    if (t->mode != RSSI_TIMING_MODE_DISABLED) {
        int enforce = t->mode == RSSI_TIMING_MODE_ENFORCE;
        wifi_timing_config tc = {
            enforce ? WIFI_TIMING_MODE_ENFORCE : WIFI_TIMING_MODE_MEASURE,
            t->rounds, t->deadline_us, t->recv_timeout_us};
        wifi_timing_result tr;
        int trc =
            wifi_timing_run(o->wifi_measure_sock, &session->s_key, initiator,
                            initiator ? "initiator" : "responder",
                            o->wifi_iface, mlocal, peer.peer_ip, &tc, &tr);
        if (enforce) {
            int combined = (rc < 0 || trc < 0)     ? -1
                           : (rc == 1 && trc == 1) ? 1
                                                   : 0;
            uint64_t done_us = 0;
            freshness_now_us(&done_us);
            set_evidence(ev, combined, observed_not_before_us, done_us);
            rc = combined;
        }
    }
    return rc;
}

/* Ranges with the peer's UWB board over this session's TCP socket. */
static int verify_uwb(SST_session_ctx_t* session, int initiator,
                      const cooperative_options* o, const uwb_range_config* c,
                      physical_evidence* ev) {
    SST_print_log(
        "UWB RANGE: role=%s max_distance_cm=%u samples=%u timeout_ms=%u",
        initiator ? "initiator" : "responder", c->max_distance_cm, c->samples,
        c->timeout_ms);
    if (session->sock < 0) {
        SST_print_error(
            "UWB ranging needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    uwb_cli* cli = uwb_cli_open(o->uwb_device);
    if (!cli) return -1;
    uwb_range_radio radio;
    uwb_cli_bind(cli, &radio);
    uwb_range_result r;
    int rc = uwb_range_run(session, c, initiator, &radio, &r);
    uwb_cli_close(cli);
    SST_print_log(
        "UWB RANGE: samples=%u/%u median_cm=%d max_distance_cm=%u local=%s",
        r.samples, c->samples, r.median_cm, c->max_distance_cm,
        r.local_pass ? "PASS" : "FAIL");
    SST_print_log("UWB RANGE: peer_median_cm=%d peer_reported=%s result=%s",
                  r.peer_median_cm,
                  peer_report_name(r.peer_reported, r.peer_reported_pass),
                  run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    return rc;
}

/* Localizes the requester against the target's fixed anchors. The target
 * initiates DS-TWR from each anchor board against the requester's tag (which
 * responds), collects the per-anchor distances, trilaterates and judges; the
 * requester takes the target's authenticated verdict as its own evidence. */
static int verify_uwb_position(SST_session_ctx_t* session, int initiator,
                               const cooperative_options* o,
                               const uwb_locate_config* c,
                               physical_evidence* ev) {
    SST_print_log(
        "UWB POSITION: role=%s anchors=%d expected=(%d,%d) tolerance_cm=%u "
        "samples=%u timeout_ms=%u",
        initiator ? "tag" : "anchors", c->n_anchors, c->expected_x_cm,
        c->expected_y_cm, c->tolerance_cm, c->samples, c->timeout_ms);
    if (session->sock < 0) {
        SST_print_error(
            "UWB position needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    uwb_locate_result r;
    int rc;
    if (initiator) {
        uwb_cli* cli = uwb_cli_open(o->uwb_device);
        if (!cli) return -1;
        uwb_range_radio radio;
        uwb_cli_bind(cli, &radio);
        rc = uwb_locate_run_tag(session, c, &radio, &r);
        uwb_cli_close(cli);
    } else {
        if (o->uwb_anchor_count != c->n_anchors) {
            SST_print_error(
                "UWB position: plan needs %d anchor devices, %d given "
                "(--uwb-anchor-dev).",
                c->n_anchors, o->uwb_anchor_count);
            return -1;
        }
        uwb_cli* cli[UWB_LOCATE_MAX_ANCHORS] = {0};
        const uwb_range_radio* radios[UWB_LOCATE_MAX_ANCHORS];
        static uwb_range_radio radio[UWB_LOCATE_MAX_ANCHORS];
        int opened = 0, ok = 1;
        for (; opened < c->n_anchors; ++opened) {
            cli[opened] = uwb_cli_open(o->uwb_anchor_devices[opened]);
            if (!cli[opened]) {
                ok = 0;
                break;
            }
            uwb_cli_bind(cli[opened], &radio[opened]);
            radios[opened] = &radio[opened];
        }
        rc = ok ? uwb_locate_run_anchors(session, c, radios, &r) : -1;
        for (int i = 0; i < opened; ++i) uwb_cli_close(cli[i]);
        if (!ok) return -1;
    }
    SST_print_log(
        "UWB POSITION: role=%s solved=%d position=(%d,%d) error_cm=%d "
        "tolerance_cm=%u local=%s result=%s",
        initiator ? "tag" : "anchors", r.solved, r.x_cm, r.y_cm, r.error_cm,
        c->tolerance_cm, r.local_pass ? "PASS" : "FAIL", run_result_name(rc));
    set_evidence(ev, rc, r.observed_not_before_us, r.collection_completed_us);
    return rc;
}

/* QR-code cooperative proximity. The robot sends a fresh nonce over the
 * authenticated SST session, the locker shows it as a QR on its framebuffer,
 * and the robot scans it with its camera and accepts only when the decoded
 * payload equals the nonce. The robot then sends its verdict over the session:
 * the locker cannot observe the scan, so it takes the robot's authenticated
 * verdict as its own evidence. Unlike the timing mechanisms it enforces no
 * response deadline, so it does not by itself resist a relay that re-renders
 * the code on a distant display. The robot's observation interval runs from
 * sending the nonce to validating the scan, the locker's from receiving the
 * nonce to receiving the verdict. */
#define PHYS_QR_PREFIX {'Q', 'R', 'C'}
#define PHYS_QR_VERDICT_PREFIX {'Q', 'R', 'V'}
#define PHYS_QR_HEX_LEN 16 /* 8 random bytes, hex-encoded */
#ifndef QR_STREAM_SCAN     /* set by CMakeLists.txt */
#define QR_STREAM_SCAN "../qr_stream_scan.py"
#endif
/* How much longer than the scan timeout the locker waits for the verdict:
 * the robot's camera start-up and shutdown. */
#define PHYS_QR_VERDICT_SLACK_MS 10000
static int verify_qr(SST_session_ctx_t* session, int initiator,
                     const cooperative_config* c, physical_evidence* ev) {
    static const unsigned char prefix[] = PHYS_QR_PREFIX;
    static const unsigned char verdict_prefix[] = PHYS_QR_VERDICT_PREFIX;
    unsigned char verdict[sizeof(verdict_prefix) + 1];
    unsigned timeout_ms = c->qr.timeout_ms;
    if (session->sock < 0) {
        SST_print_error("QR: needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    if (!initiator) {
        /* Locker (responder): receive the robot's fresh nonce, display it as
         * a QR, and wait for the robot's verdict. */
        session_ctl_timeout saved;
        if (session_ctl_timeout_set(session->sock, timeout_ms, &saved))
            return -1;
        unsigned char msg[sizeof(prefix) + PHYS_QR_HEX_LEN];
        int rc = session_ctl_recv(session, prefix, sizeof(prefix), msg,
                                  sizeof(msg), "qr nonce");
        session_ctl_timeout_restore(session->sock, &saved);
        if (rc) {
            SST_print_error("QR: no nonce from the robot.");
            return -1;
        }
        char hex[PHYS_QR_HEX_LEN + 1];
        memcpy(hex, msg + sizeof(prefix), PHYS_QR_HEX_LEN);
        hex[PHYS_QR_HEX_LEN] = '\0';
        uint64_t t0 = 0, t1 = 0;
        freshness_now_us(&t0);
        if (qr_display_entity_id(hex)) {
            SST_print_error("QR: failed to display the nonce.");
            return -1;
        }
        SST_print_log("QR: displayed robot nonce %s", hex);
        if (session_ctl_timeout_set(
                session->sock, timeout_ms + PHYS_QR_VERDICT_SLACK_MS, &saved))
            return -1;
        rc = session_ctl_recv(session, verdict_prefix, sizeof(verdict_prefix),
                              verdict, sizeof(verdict), "qr verdict");
        session_ctl_timeout_restore(session->sock, &saved);
        freshness_now_us(&t1);
        if (rc || verdict[sizeof(verdict_prefix)] > 1) {
            SST_print_error("QR: no valid verdict from the robot.");
            return -1;
        }
        int pass = verdict[sizeof(verdict_prefix)];
        SST_print_log("QR: robot reported %s", pass ? "PASS" : "FAIL");
        set_evidence(ev, pass, t0, t1);
        return pass;
    }
    /* Robot (initiator): generate a fresh nonce, send it to the locker, then
     * wait until that exact code appears on the display in front of the
     * camera. */
    unsigned char rnd[PHYS_QR_HEX_LEN / 2];
    FILE* u = fopen("/dev/urandom", "rb");
    if (!u || fread(rnd, 1, sizeof(rnd), u) != sizeof(rnd)) {
        if (u) fclose(u);
        SST_print_error("QR: could not read /dev/urandom.");
        return -1;
    }
    fclose(u);
    char expected[PHYS_QR_HEX_LEN + 1];
    for (unsigned i = 0; i < sizeof(rnd); ++i)
        snprintf(expected + i * 2, 3, "%02x", rnd[i]);
    unsigned char msg[sizeof(prefix) + PHYS_QR_HEX_LEN];
    memcpy(msg, prefix, sizeof(prefix));
    memcpy(msg + sizeof(prefix), expected, PHYS_QR_HEX_LEN);
    uint64_t t0 = 0, t1 = 0;
    freshness_now_us(&t0);
    if (session_ctl_send(session, msg, sizeof(msg))) {
        SST_print_error("QR: failed to send the session nonce.");
        return -1;
    }
    char scanned[128] = {0};
    /* qr_stream_scan.py keeps one camera stream running and decodes its
     * frames until the code equals the nonce or the plan's timeout expires,
     * so the camera does not restart for each attempt. */
    char cmd[512];
    int len = snprintf(cmd, sizeof(cmd), "python3 '%s' %s %u 2>/dev/null",
                       QR_STREAM_SCAN, expected, timeout_ms);
    int match = 0, scan_rc = -1;
    FILE* sp = len > 0 && (size_t)len < sizeof(cmd) ? popen(cmd, "r") : NULL;
    if (sp) {
        size_t got = fread(scanned, 1, sizeof(scanned) - 1, sp);
        scanned[got] = '\0';
        while (got && (scanned[got - 1] == '\n' || scanned[got - 1] == '\r' ||
                       scanned[got - 1] == ' '))
            scanned[--got] = '\0';
        int rc = pclose(sp);
        scan_rc = got > 0 ? 0 : -1;
        match = (rc == 0) && !strcmp(scanned, expected);
    }
    freshness_now_us(&t1);
    SST_print_log("QR: expected=%s scanned=%s match=%d", expected,
                  scan_rc == 0 ? scanned : "(none)", match);
    set_evidence(ev, match ? 1 : 0, t0, t1);
    memcpy(verdict, verdict_prefix, sizeof(verdict_prefix));
    verdict[sizeof(verdict_prefix)] = match ? 1 : 0;
    if (session_ctl_send(session, verdict, sizeof(verdict))) {
        SST_print_error("QR: failed to send the verdict to the locker.");
        return -1;
    }
    return match ? 1 : 0;
}

/* Every cooperative method an endpoint can run: the physical requirement it
 * verifies (e.g. "PROXIMITY"), its method id, how to read its settings from the
 * plan (1 selected, 0 absent/DUMMY, -1 malformed or another method of the same
 * requirement), and how to run it once selected (1 pass, 0 fail, -1 aborted,
 * with its evidence). Several methods can share a requirement; Auth selects one
 * per requirement, so the others return -1 and the runner tries the next. */
typedef struct {
    const char* requirement;
    const char* id;
    int (*select)(const char* plan, cooperative_config* c);
    int (*verify)(SST_session_ctx_t* session, int initiator,
                  const cooperative_options* o, const cooperative_config* c,
                  physical_evidence* ev);
} cooperative_method;

static int select_ir(const char* plan, cooperative_config* c) {
    return hk_plan_config(plan, &HK_IR, &c->hk);
}
static int select_lifi(const char* plan, cooperative_config* c) {
    return hk_plan_config(plan, &HK_LIFI, &c->hk);
}
static int select_echo(const char* plan, cooperative_config* c) {
    return ultrasonic_echo_plan_config(plan, &c->echo.config,
                                       &c->echo.identity);
}
static int select_ambient(const char* plan, cooperative_config* c) {
    return ambient_audio_plan_config(plan, &c->ambient.config,
                                     &c->ambient.identity);
}
static int select_ble(const char* plan, cooperative_config* c) {
    int rc = ble_adv_rssi_plan_config(plan, &c->ble.rssi);
    return rc == 1 ? rssi_timing_plan_config(plan, "BLE_RSSI", &c->ble.timing)
                   : rc;
}
static int select_wifi(const char* plan, cooperative_config* c) {
    int rc = rssi_plan_config(plan, "WIFI_RSSI", &c->wifi.rssi);
    return rc == 1 ? rssi_timing_plan_config(plan, "WIFI_RSSI", &c->wifi.timing)
                   : rc;
}
static int select_uwb(const char* plan, cooperative_config* c) {
    return uwb_range_plan_config(plan, &c->uwb);
}
static int select_uwb_position(const char* plan, cooperative_config* c) {
    return uwb_locate_plan_config(plan, &c->locate);
}
static int select_qr(const char* plan, cooperative_config* c) {
    plan_json j;
    int params;
    int rc = plan_check(plan, "PROXIMITY", "QR", "MUTUAL", &j, &params);
    if (rc != 1) return rc;
    long timeout = 20000; /* default if the plan omits timeout_ms */
    int field = plan_json_field(&j, params, "timeout_ms");
    if (params < -1 || (params >= 0 && j.t[params].type != '{') ||
        (field != -1 && plan_json_int(&j, field, 1, 120000, &timeout)))
        return -1;
    c->qr.timeout_ms = (unsigned)timeout;
    return 1;
}
static int run_ir(SST_session_ctx_t* s, int initiator,
                  const cooperative_options* o, const cooperative_config* c,
                  physical_evidence* ev) {
    (void)o;
    return verify_hk(s, initiator, &HK_IR, &c->hk, ev);
}
static int run_lifi(SST_session_ctx_t* s, int initiator,
                    const cooperative_options* o, const cooperative_config* c,
                    physical_evidence* ev) {
    (void)o;
    return verify_hk(s, initiator, &HK_LIFI, &c->hk, ev);
}
static int run_echo(SST_session_ctx_t* s, int initiator,
                    const cooperative_options* o, const cooperative_config* c,
                    physical_evidence* ev) {
    return verify_ultrasound_echo(s, initiator, o, &c->echo.config,
                                  &c->echo.identity, ev);
}
static int run_ambient(SST_session_ctx_t* s, int initiator,
                       const cooperative_options* o,
                       const cooperative_config* c, physical_evidence* ev) {
    return verify_ambient_audio(s, initiator, o, &c->ambient.config,
                                &c->ambient.identity, ev);
}
static int run_ble(SST_session_ctx_t* s, int initiator,
                   const cooperative_options* o, const cooperative_config* c,
                   physical_evidence* ev) {
    return verify_ble_rssi(s, initiator, o, &c->ble.rssi, &c->ble.timing, ev);
}
static int run_wifi(SST_session_ctx_t* s, int initiator,
                    const cooperative_options* o, const cooperative_config* c,
                    physical_evidence* ev) {
    return verify_wifi_rssi(s, initiator, o, &c->wifi.rssi, &c->wifi.timing,
                            ev);
}
static int run_uwb(SST_session_ctx_t* s, int initiator,
                   const cooperative_options* o, const cooperative_config* c,
                   physical_evidence* ev) {
    return verify_uwb(s, initiator, o, &c->uwb, ev);
}
static int run_uwb_position(SST_session_ctx_t* s, int initiator,
                            const cooperative_options* o,
                            const cooperative_config* c,
                            physical_evidence* ev) {
    return verify_uwb_position(s, initiator, o, &c->locate, ev);
}
static int run_qr(SST_session_ctx_t* s, int initiator,
                  const cooperative_options* o, const cooperative_config* c,
                  physical_evidence* ev) {
    (void)o;
    return verify_qr(s, initiator, c, ev);
}

/* Candidate methods grouped by physical requirement. Methods of the same
 * requirement are alternatives (Auth selects one); different requirements are
 * verified and recorded independently and never substitute for one another. */
static const cooperative_method COOPERATIVE_METHODS[] = {
    {"PROXIMITY", "IR", select_ir, run_ir},
    {"PROXIMITY", "LIFI", select_lifi, run_lifi},
    {"PROXIMITY", "ULTRASOUND", select_echo, run_echo},
    {"PROXIMITY", "BLE_RSSI", select_ble, run_ble},
    {"PROXIMITY", "WIFI_RSSI", select_wifi, run_wifi},
    {"PROXIMITY", "UWB", select_uwb, run_uwb},
    {"PROXIMITY", "QR", select_qr, run_qr},
    {"POSITION_IN_REGION", "UWB_POSITION", select_uwb_position,
     run_uwb_position},
    {"SHARED_ACOUSTIC_ENVIRONMENT", "AMBIENT_AUDIO", select_ambient,
     run_ambient},
};

/* The distinct cooperative requirements, in execution order. Both endpoints
 * iterate this same order so their sequential exchanges stay aligned. */
static const char* const COOPERATIVE_REQUIREMENTS[] = {
    "PROXIMITY", "POSITION_IN_REGION", "SHARED_ACOUSTIC_ENVIRONMENT"};

/* Runs one cooperative requirement: selects the single method Auth chose for it
 * (other candidates of the same requirement return -1), runs it, and records
 * the result under the requirement id. @return 1 passed, 0 nothing to run
 * (absent or DUMMY), -1 required but unsupported/malformed or the run did not
 * pass. *ran_method, when non-NULL and a method ran, receives its id. */
static int verify_requirement(SST_session_ctx_t* session, int initiator,
                              const cooperative_options* opts,
                              action_evidence* evidence,
                              const char* requirement,
                              const char** ran_method) {
    const cooperative_method* selected = NULL;
    cooperative_config config;
    int malformed = 0;
    action_evidence_invalidate(evidence, requirement);
    for (size_t i = 0;
         i < sizeof(COOPERATIVE_METHODS) / sizeof(*COOPERATIVE_METHODS); ++i) {
        if (strcmp(COOPERATIVE_METHODS[i].requirement, requirement)) continue;
        cooperative_config c;
        int rc = COOPERATIVE_METHODS[i].select(session->s_key.challenge, &c);
        if (rc == 1 && !selected) {
            selected = &COOPERATIVE_METHODS[i];
            config = c;
        }
        malformed |= rc < 0; /* -1 for the other methods of this requirement */
    }
    if (!selected) {
        if (malformed) {
            SST_print_error("Invalid or unsupported Auth %s plan.",
                            requirement);
            return -1;
        }
        return 0; /* requirement absent or DUMMY: nothing to run */
    }
    if (ran_method) *ran_method = selected->id;
    physical_evidence ev = {0};
    int rc = selected->verify(session, initiator, opts, &config, &ev);
    SST_print_log(
        "%s evidence: method=%s complete=%d local_pass=%d "
        "observation_time_known=%d observed_not_before_us=%llu "
        "collection_completed_us=%llu",
        requirement, selected->id, ev.complete, ev.local_pass,
        ev.observation_time_known,
        (unsigned long long)ev.observed_not_before_us,
        (unsigned long long)ev.collection_completed_us);
    if (action_evidence_record(evidence, requirement, selected->id, &ev)) {
        SST_print_error("%s: could not store the evidence.", requirement);
        return -1;
    }
    return rc == 1 ? 1 : -1;
}

/* Called after handshake for every transport; Auth's verificationPlan decides
 * which cooperative requirements run. Each present requirement is executed in
 * COOPERATIVE_REQUIREMENTS order and recorded under its own id; a requirement
 * is never substituted by another. The action gate separately enforces which of
 * these this action requires and their freshness.
 * @return 1 when every cooperative requirement that ran passed, 0 otherwise. */
static int verify_cooperative(SST_session_ctx_t* session, int initiator,
                              const cooperative_options* opts,
                              action_evidence* evidence) {
    int all_passed = 1, require_met = opts->require_method == NULL;
    for (size_t r = 0; r < sizeof(COOPERATIVE_REQUIREMENTS) /
                               sizeof(*COOPERATIVE_REQUIREMENTS);
         ++r) {
        const char* ran = NULL;
        int rc = verify_requirement(session, initiator, opts, evidence,
                                    COOPERATIVE_REQUIREMENTS[r], &ran);
        if (rc < 0) all_passed = 0;
        if (ran && opts->require_method && !strcmp(ran, opts->require_method))
            require_met = 1;
    }
    if (opts->require_method && !require_met) {
        SST_print_error("%s required for this run, but Auth did not select it.",
                        opts->require_method);
        return 0;
    }
    return all_passed;
}
#endif
