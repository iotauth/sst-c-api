#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../src/c_api.h"
#include "../../src/c_common.h"
#include "physical_options.h"
#include "qr_io.h"

#ifdef HAVE_GGWAVE_TRANSPORT
#include "../../physical/ultrasonic_com/ggwave_sst_handshake.h"
#endif
#ifdef HAVE_IR_TRANSPORT
#include "../../physical/ir_com/ir_sst_handshake.h"
#endif
#ifdef HAVE_LIFI_TRANSPORT
#include "../../physical/lifi_com/lifi_sst_handshake.h"
#endif
#ifdef HAVE_BT_TRANSPORT
#include "../../physical/bluetooth_com/bt_sst_handshake.h"
#endif

// True when Auth's plan grants `role` ("requester"/"target") the sensor `cap`,
// read from the plan's effectiveCapabilities. This is how the robot confirms
// Auth actually assigned it a camera before scanning.
static int plan_grants_capability(const char* challenge, const char* role,
                                  const char* cap) {
    plan_json j;
    if (plan_json_parse(challenge, &j)) return 0;
    int caps = plan_json_field(&j, 0, "effectiveCapabilities");
    int sensors =
        plan_json_field(&j, plan_json_field(&j, caps, role), "sensors");
    if (sensors < 0 || j.t[sensors].type != '[') return 0;
    for (int i = sensors + 1; i < j.t[sensors].next; i = j.t[i].next)
        if (plan_json_is(&j, i, cap)) return 1;
    return 0;
}

// Captures one frame and decodes a QR holding an entity name, writing it to
// `out` (capacity `n`). Retries a few times, since a single frame can miss.
// @return 0 on success, -1 on error or when the code is not an entity name.
static int qr_scan_entity_id(char* out, size_t n) {
    char image[256], cmd[512];
    if (qr_temp_file("robot_qr", ".jpg", image, sizeof(image))) {
        SST_print_error("QR scan: could not create the image file.");
        return -1;
    }
    int rc = -1;
    for (int attempt = 1; attempt <= 3 && rc < 0; ++attempt) {
        snprintf(cmd, sizeof(cmd),
                 "rpicam-jpeg -o '%s' -t 1500 --width 1640 --height 1232 "
                 "--nopreview >/dev/null 2>&1",
                 image);
        if (system(cmd) != 0) {
            SST_print_error("QR scan: camera capture failed (attempt %d/3).",
                            attempt);
            continue;
        }
        snprintf(cmd, sizeof(cmd), "zbarimg --quiet --raw '%s' 2>/dev/null",
                 image);
        FILE* p = popen(cmd, "r");
        if (!p) break;
        char buf[128] = {0};
        char* got = fgets(buf, sizeof(buf), p);
        pclose(p);
        if (got) {
            buf[strcspn(buf, "\r\n")] = '\0';
            if (qr_is_entity_name(buf, n)) {
                snprintf(out, n, "%s", buf);
                rc = 0;
                continue;
            }
            if (buf[0]) {
                SST_print_error("QR scan: the code is not an entity name.");
                break;
            }
        }
        SST_print_log("QR scan: no code decoded (attempt %d/3); retrying.",
                      attempt);
    }
    unlink(image);
    return rc;
}

static int physical_wifi_wait_ready(SST_session_ctx_t* session,
                                    unsigned timeout_ms) {
    static const unsigned char prefix[] = PHYS_WIFI_READY_PREFIX;
    unsigned char msg[sizeof(prefix)];
    session_ctl_timeout saved;
    if (session_ctl_timeout_set(session->sock, timeout_ms, &saved)) return -1;
    int rc = session_ctl_recv(session, prefix, sizeof(prefix), msg, sizeof(msg),
                              "wifi ready");
    session_ctl_timeout_restore(session->sock, &saved);
    return rc;
}

// Robot: after the handshake, wait for the locker's AP-ready signal, join the
// measurement AP with the Auth-provided credentials, and connect the
// measurement socket. Sets o->co.wifi_measure_sock. @return 0 or -1.
static int physical_wifi_measure_setup_robot(physical_options* o,
                                             SST_session_ctx_t* session) {
    wifi_measure_cfg cfg;
    if (physical_wifi_measure_parse(session->s_key.challenge, o->wifi_peer,
                                    o->wifi_measure_port, &cfg)) {
        SST_print_error(
            "WIFI RSSI: plan has no measurement Wi-Fi credentials.");
        return -1;
    }
    if (!o->wifi_link_script) {
        SST_print_error("WIFI RSSI: no --wifi-link-script to join the AP.");
        return -1;
    }
    SST_print_log("WIFI RSSI: waiting for the locker's AP-ready signal.");
    if (physical_wifi_wait_ready(session, PHYS_MEASURE_LINK_WAIT_MS)) {
        SST_print_error("WIFI RSSI: no AP-ready signal from the locker.");
        return -1;
    }
    SST_print_log("WIFI RSSI: joining measurement AP (ssid=%s) via %s",
                  cfg.ssid, o->wifi_link_script);
    int up = wifi_measure_link_up(o->wifi_link_script, o->co.wifi_iface, 0,
                                  o->wifi_link_minutes, cfg.ssid, cfg.password);
    memset(cfg.password, 0, sizeof(cfg.password));
    if (up) {
        SST_print_error("WIFI RSSI: failed to join the measurement AP.");
        return -1;
    }
    char peer_ip[16];
    int msock = wifi_measure_connect(o->co.wifi_iface, cfg.host, cfg.port, 50,
                                     peer_ip, sizeof(peer_ip));
    if (msock < 0) {
        SST_print_error("WIFI RSSI: failed to connect to %s:%d.", cfg.host,
                        cfg.port);
        return -1;
    }
    SST_print_log("WIFI RSSI: measurement link connected to %s:%d (peer %s)",
                  cfg.host, cfg.port, peer_ip);
    o->co.wifi_measure_sock = msock;
    return 0;
}

#ifdef HAVE_BT_TRANSPORT
static int physical_ble_wait_ready(SST_session_ctx_t* session,
                                   unsigned timeout_ms) {
    static const unsigned char prefix[] = PHYS_BLE_READY_PREFIX;
    unsigned char msg[sizeof(prefix)];
    session_ctl_timeout saved;
    if (session_ctl_timeout_set(session->sock, timeout_ms, &saved)) return -1;
    int rc = session_ctl_recv(session, prefix, sizeof(prefix), msg, sizeof(msg),
                              "ble ready");
    session_ctl_timeout_restore(session->sock, &saved);
    return rc;
}
#endif

// Robot: wait for the locker's BLE-ready signal, connect the BLE L2CAP
// measurement link to the locker's LE address (--bt-peer), request the
// connection interval, and record the negotiated value. @return 0/-1.
static int physical_ble_measure_setup_robot(physical_options* o,
                                            SST_session_ctx_t* session) {
#ifndef HAVE_BT_TRANSPORT
    (void)o;
    (void)session;
    SST_print_error("BLE timing needs BlueZ support (HAVE_BT_TRANSPORT).");
    return -1;
#else
    if (!o->bt_peer) {
        SST_print_error(
            "BLE RSSI: timing needs the locker's LE address (--bt-peer).");
        return -1;
    }
    SST_print_log("BLE RSSI: waiting for the locker's BLE-ready signal.");
    if (physical_ble_wait_ready(session, PHYS_MEASURE_LINK_WAIT_MS)) {
        SST_print_error("BLE RSSI: no BLE-ready signal from the locker.");
        return -1;
    }
    int sock = -1;
    for (int attempt = 0; attempt < 20 && sock < 0; ++attempt) {
        sock = bt_link_connect(o->bt_peer, o->co.ble_timing_psm);
        if (sock < 0) session_ctl_sleep_ms(500);
    }
    if (sock < 0) {
        SST_print_error(
            "BLE RSSI: failed to connect the BLE measurement link to %s.",
            o->bt_peer);
        return -1;
    }
    SST_print_log("BLE RSSI: BLE measurement link connected to %s.",
                  o->bt_peer);
    uint16_t got = 0;
    if (ble_timing_request_interval(
            sock, (uint16_t)o->co.ble_timing_interval_units, &got) == 0) {
        o->co.ble_timing_negotiated_units = got;
        SST_print_log(
            "BLE RSSI: conn interval requested_units=%u negotiated_units=%u "
            "requested_ms=%.2f negotiated_ms=%.2f",
            o->co.ble_timing_interval_units, got,
            o->co.ble_timing_interval_units * 1.25, got * 1.25);
    } else {
        o->co.ble_timing_negotiated_units = 0;
        SST_print_log(
            "BLE RSSI: conn interval requested_units=%u negotiated=unknown "
            "(update/readback failed)",
            o->co.ble_timing_interval_units);
    }
    o->co.ble_measure_sock = sock;
    return 0;
#endif
}

// Executes one requester-local check's selected verification method from the
// physical presence verification plan received from Auth (e.g.
// "HUMAN_PRESENCE", provisioned by the policy's RequesterLocalChecks), and
// reports whether it passed.
//
// Supported method: "CAMERA_PERSON" (one camera frame through
// physical/camera_com/human_presence). It records no action-gate evidence: a
// requester-local check is enforced here, by its return value, not by the
// gate, so it must not also be listed in the plan's requiredChecks. Any other
// selected method fails closed, DUMMY included (no sensor, never evidence).
//
// This is separate from the handshake transport decision (which channel
// carries the SST handshake with a target entity): secure_connect_to_server()
// resolves that on its own from the same challenge.
// @param challenge The physical presence verification plan JSON (the whole
// plan, covering every check).
// @param check_id The check to execute, e.g. "HUMAN_PRESENCE". If the plan's
// verificationPlan has no such check, this is a no-op success (the action
// didn't require it).
// @return true if the check passed (or was absent from the plan, or there is
// no plan), false if the plan is malformed, or the check is present but failed
// or its method is not implemented in this demo.
static bool execute_check(const char* challenge, const char* check_id) {
    plan_json j;
    if (challenge && !*challenge) return true;  // no plan requires nothing
    if (!challenge || plan_json_parse(challenge, &j)) {
        SST_print_error("%s: could not parse the plan.", check_id);
        return false;
    }
    int vp = plan_json_field(&j, 0, "verificationPlan");
    int ck = vp >= 0 ? plan_json_field(&j, vp, check_id) : vp;
    if (ck == -1) {
        // This check isn't part of the plan; the action didn't require it.
        return true;
    }
    int sm = ck < 0 ? -1 : plan_json_field(&j, ck, "selectedMethod");
    int params = sm < 0 ? -1 : plan_json_field(&j, sm, "parameters");
    char method[64] = {0};
    if (sm < 0 || plan_json_name(&j, plan_json_field(&j, sm, "method"), method,
                                 sizeof(method))) {
        SST_print_error("%s: plan has no selected method.", check_id);
        return false;
    }
    SST_print_log("%s: selected verification method: %s", check_id, method);

    // Requester-local camera person check: capture one frame and run the
    // OpenCV person detector (physical/camera_com/human_presence). Fail-closed:
    // a detected person, or any detector/camera error, denies the action.
    if (strcmp(method, "CAMERA_PERSON") == 0) {
        // min_confidence (string or number in (0, 1], as Auth validates it;
        // default 0.5) is validated before it reaches the shell command below.
        double min_conf = 0.5;
        int mc =
            params < 0 ? -1 : plan_json_field(&j, params, "min_confidence");
        if (mc != -1) {
            char text[32] = {0};
            const char* s = mc < 0 ? NULL : j.t[mc].start;
            const char* e = mc < 0 ? NULL : j.t[mc].end;
            if (s && j.t[mc].type == '"') {
                s++;
                e--;
            }
            char* rest = NULL;
            if (s && e > s && (size_t)(e - s) < sizeof(text)) {
                memcpy(text, s, (size_t)(e - s));
                min_conf = strtod(text, &rest);
            }
            if (!rest || rest == text || *rest != '\0' ||
                !(min_conf > 0.0 && min_conf <= 1.0)) {
                SST_print_error("%s: plan has invalid min_confidence.",
                                check_id);
                return false;
            }
        }
        uint64_t observed_us = 0;
        freshness_now_us(&observed_us);
        const char* base = getenv("HUMAN_PRESENCE_CMD");
        if (!base || !*base) base = "python3 -m human_presence";
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "%s --capture --min-confidence %.3f", base,
                 min_conf);
        FILE* p = popen(cmd, "r");
        if (!p) {
            SST_print_error("%s: could not run the person detector.", check_id);
            return false;
        }
        char line[256];
        int present = 0, got = 0;
        double confidence = 0.0;
        while (fgets(line, sizeof(line), p)) {
            int pr, cnt;
            double cf;
            if (sscanf(line, "PERSON present=%d count=%d confidence=%lf", &pr,
                       &cnt, &cf) == 3) {
                present = pr;
                confidence = cf;
                got = 1;
            }
        }
        int status = pclose(p);
        if (!got || status != 0) {
            SST_print_error("%s: person detector failed (fail-closed).",
                            check_id);
            return false;
        }
        // Safety requirement HumanAbsent: the action may proceed only when no
        // person is in the camera-observed region, so a detected person fails.
        int pass = !present &&
                   freshness_local_check_fresh(&j, ck, observed_us, check_id);
        SST_print_log(
            "%s: CAMERA_PERSON person_present=%d confidence=%.3f min=%.3f "
            "requires=absent local=%s",
            check_id, present, confidence, min_conf, pass ? "PASS" : "FAIL");
        return pass ? true : false;
    }

    SST_print_error(
        "%s: verification method %s is not implemented in this demo "
        "(fail-closed).",
        check_id, method);
    return false;
}

// The locker to target when its ID is not scanned from its QR code (--scan-qr
// off, Camera not granted by Auth, or the scan failed; see qr_io.h).
static const char* const DEFAULT_LOCKER_ID = "net1.locker1";

int main(int argc, char* argv[]) {
    physical_options opts;
    physical_options_parse(argc, argv, 1, &opts);
    const char* comm_type = opts.comm_type;

    // Initialize SST context with configuration file
    SST_ctx_t* ctx = init_SST(opts.config_path);
    if (ctx == NULL) {
        SST_print_error_exit("init_SST() failed.");
    }

    // Case 1: solo action, no target entity. Request authorization for
    // gripping an item on the floor (purpose index 0: "action":"GRIP_ITEM").
    // Runs first since it needs no peer entity to be reachable.
    session_key_list_t* grip_s_key_list =
        get_session_key_with_index(ctx, 0, NULL);
    if (grip_s_key_list == NULL) {
        SST_print_error_exit(
            "Failed get_session_key_with_index() for GRIP_ITEM.");
    }
    SST_print_log("Received authorization for GRIP_ITEM successfully!");
    // Whether Auth granted this robot a camera (read from the GRIP_ITEM plan's
    // effectiveCapabilities), gating the QR scan below.
    int camera_granted =
        opts.scan_qr &&
        plan_grants_capability(grip_s_key_list->s_key[0].challenge, "requester",
                               "CAMERA");
    action_evidence grip_evidence;
    if (action_evidence_init(&grip_evidence, "GRIP_ITEM",
                             &grip_s_key_list->s_key[0])) {
        SST_print_error_exit("Failed to start GRIP_ITEM evidence.");
    }

    if (!execute_check(grip_s_key_list->s_key[0].challenge, "HUMAN_PRESENCE")) {
        SST_print_error_exit(
            "Physical presence verification failed for GRIP_ITEM.");
    }
    physical_action_gate(&grip_s_key_list->s_key[0], "GRIP_ITEM",
                         &grip_evidence);
    free_session_key_list_t(grip_s_key_list);

    // Case 2: interactive action, targeting a specific locker identified at
    // runtime (not known ahead of time, so it can't live in a static config
    // purpose slot). The purpose is built dynamically with the scanned ID.
    static char scanned_id[MAX_ENTITY_NAME_LENGTH + 1];
    const char* target_locker;
    if (camera_granted &&
        qr_scan_entity_id(scanned_id, sizeof(scanned_id)) == 0) {
        target_locker = scanned_id;
        SST_print_log(
            "Scanned locker ID from camera QR (Auth-granted Camera): %s",
            target_locker);
    } else {
        if (opts.scan_qr && !camera_granted)
            SST_print_log(
                "QR scan requested but Auth did not grant Camera; using "
                "default locker ID.");
        else if (opts.scan_qr)
            SST_print_error("QR scan failed; using default locker ID.");
        target_locker = DEFAULT_LOCKER_ID;
        SST_print_log("Locker ID: %s", target_locker);
    }

    char retrieve_purpose[MAX_PURPOSE_LENGTH + 1];
    snprintf(retrieve_purpose, sizeof(retrieve_purpose),
             "{\"action\":\"RETRIEVE_ITEM\",\"target\":\"%s\"}", target_locker);

    session_key_list_t* s_key_list =
        get_session_key_with_purpose(ctx, retrieve_purpose, NULL);
    if (s_key_list == NULL) {
        SST_print_error_exit(
            "Failed get_session_key_with_purpose() for RETRIEVE_ITEM.");
    }
    SST_print_log("Received session key for RETRIEVE_ITEM successfully!");
    // Fresh evidence for this operation only, bound to this key.
    action_evidence retrieve_evidence;
    if (action_evidence_init(&retrieve_evidence, "RETRIEVE_ITEM",
                             &s_key_list->s_key[0])) {
        SST_print_error_exit("Failed to start RETRIEVE_ITEM evidence.");
    }

    // Securely connect to target Locker server. --comm_type picks the
    // transport for this robot<->Locker handshake only; the session key
    // itself was still obtained from Auth over TCP either way.
    SST_session_ctx_t* session_ctx = NULL;
    if (strcmp(comm_type, "tcp") == 0) {
        session_ctx = secure_connect_to_server(&s_key_list->s_key[0], ctx);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed secure_connect_to_server().");
        }
    } else if (strcmp(comm_type, "ultrasound") == 0) {
#ifdef HAVE_GGWAVE_TRANSPORT
        session_ctx = secure_connect_to_server_via_ggwave(
            &s_key_list->s_key[0], opts.co.mic_device, opts.co.spk_device);
        if (session_ctx == NULL) {
            SST_print_error_exit(
                "Failed secure_connect_to_server_via_ggwave().");
        }
        SST_print_log(
            "Robot: GGWAVE handshake with Locker succeeded. (Ongoing secure "
            "messaging over ultrasound is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no ggwave/ALSA support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type ultrasound.");
#endif
    } else if (strcmp(comm_type, "ir") == 0) {
#ifdef HAVE_IR_TRANSPORT
        session_ctx = secure_connect_to_server_via_ir(&s_key_list->s_key[0]);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed secure_connect_to_server_via_ir().");
        }
        SST_print_log(
            "Robot: IR handshake with Locker succeeded. (Ongoing secure "
            "messaging over IR is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no pigpio/IR support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type ir.");
#endif
    } else if (strcmp(comm_type, "lifi") == 0) {
#ifdef HAVE_LIFI_TRANSPORT
        session_ctx = secure_connect_to_server_via_lifi(&s_key_list->s_key[0]);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed secure_connect_to_server_via_lifi().");
        }
        SST_print_log(
            "Robot: LiFi handshake with Locker succeeded. (Ongoing secure "
            "messaging over LiFi is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no pigpio/LiFi support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type lifi.");
#endif
    } else if (strcmp(comm_type, "bluetooth") == 0) {
#ifdef HAVE_BT_TRANSPORT
        if (opts.bt_peer == NULL) {
            SST_print_error_exit("--comm_type bluetooth needs --bt-peer.");
        }
        session_ctx = secure_connect_to_server_via_bt(&s_key_list->s_key[0],
                                                      opts.bt_peer);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed secure_connect_to_server_via_bt().");
        }
#else
        SST_print_error_exit(
            "This build has no BlueZ/Bluetooth support (Linux only). Rebuild "
            "on the Raspberry Pi to use --comm_type bluetooth.");
#endif
    } else {
        SST_print_error_exit(
            "Unknown --comm_type '%s'. Expected tcp, ir, lifi, ultrasound, "
            "or bluetooth.",
            comm_type);
    }

    opts.co.local_name = ctx->config.name;
    opts.co.expected_peer = target_locker;

    // After the TCP handshake, join the Locker's Auth-provisioned measurement
    // Wi-Fi link (separate from the handshake): wait for the Locker's AP-ready
    // signal over the session, then connect the dedicated measurement socket.
    if (physical_plan_needs_wifi_link(session_ctx->s_key.challenge) &&
        physical_wifi_measure_setup_robot(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the measurement Wi-Fi link.");
    }
    // BLE_RSSI with timing: connect the separate BLE L2CAP measurement link to
    // the locker (separate from the TCP handshake/control transport).
    if (physical_plan_needs_ble_link(session_ctx->s_key.challenge) &&
        physical_ble_measure_setup_robot(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the BLE measurement link.");
    }

    int co_passed =
        verify_cooperative(session_ctx, 1, &opts.co, &retrieve_evidence);
    physical_wifi_measure_cleanup(&opts);
    physical_ble_measure_cleanup(&opts);
    if (!co_passed) {
        // A --require-<method> run stops here; otherwise the gate decides.
        if (opts.co.require_method)
            SST_print_error_exit(
                "RETRIEVE_ITEM: cooperative verification failed with %s "
                "required.",
                opts.co.require_method);
        SST_print_log("Robot: cooperative verification did not pass here.");
    }
    // The local check runs last, right before the gate, so that its
    // observation is as recent as possible when the action starts.
    if (!execute_check(s_key_list->s_key[0].challenge, "HUMAN_PRESENCE")) {
        SST_print_error_exit("HUMAN_PRESENCE verification failed.");
    }
    // The gate decides over every check the plan requires.
    physical_action_gate(&session_ctx->s_key, "RETRIEVE_ITEM",
                         &retrieve_evidence);

    if (physical_options_has_socket(&opts)) {
        sleep(1);
        pthread_t thread;
        pthread_create(&thread, NULL, &receive_thread_read_one_each,
                       (void*)session_ctx);

        // Send secure messages to Locker
        int msg =
            send_secure_message("Robot: Hello Locker!",
                                strlen("Robot: Hello Locker!"), session_ctx);
        if (msg < 0) {
            SST_print_error_exit("Failed send_secure_message().");
        }
        sleep(1);

        msg = send_secure_message("Robot: Physical presence verified.",
                                  strlen("Robot: Physical presence verified."),
                                  session_ctx);
        if (msg < 0) {
            SST_print_error_exit("Failed send_secure_message().");
        }
        sleep(1);

        pthread_cancel(thread);
        pthread_join(thread, NULL);
    }
    free_session_ctx(session_ctx);
    free_session_key_list_t(s_key_list);
    free_SST_ctx_t(ctx);

    return 0;
}
