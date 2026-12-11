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

// Executes one requester-local check's selected verification method from the
// physical presence verification plan received from Auth (e.g.
// "HUMAN_PRESENCE", provisioned by the policy's RequesterLocalChecks), and
// reports whether it passed.
//
// Supported method: "CAMERA_PERSON" (one camera frame through
// entity/python/human_presence). It records no action-gate evidence: a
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
// @return true if the check passed (or was absent from the plan), false if
// the plan is malformed, or the check is present but failed or its method is
// not implemented in this demo.
static bool execute_check(const char* challenge, const char* check_id) {
    plan_json j;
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
    // OpenCV person detector (entity/python/human_presence). Fail-closed: a
    // missing person, or any detector/camera error, denies the action.
    if (strcmp(method, "CAMERA_PERSON") == 0) {
        // min_confidence (string or number in [0, 1], default 0.5) is
        // validated before it reaches the shell command below.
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
                !(min_conf >= 0.0 && min_conf <= 1.0)) {
                SST_print_error("%s: plan has invalid min_confidence.",
                                check_id);
                return false;
            }
        }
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
        int pass = !present;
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

// Resolves the Locker's address on the direct Wi-Fi link for --comm_type wifi.
// Mirrors c_api.c's TCP resolve_target_server_address: the WIFI handshake
// transport method in the plan Auth sent (s_key->challenge.handshakeTransport)
// carries the Locker's Wi-Fi-link host/port, filled from the Wi-Fi challenge
// catalog. Falls back to --wifi-peer and the config port when the plan carries
// no WIFI address (e.g. an older catalog with empty WIFI parameters).
static void resolve_wifi_peer_address(const session_key_t* s_key,
                                      const SST_ctx_t* ctx,
                                      const char* fallback_host, char* out_host,
                                      size_t out_host_size, int* out_port) {
    char check_obj[512];
    char method[64] = {0};
    char port_str[16] = {0};
    if (extract_json_object_value(s_key->challenge, "handshakeTransport",
                                  check_obj, sizeof(check_obj)) == 0 &&
        parse_json_string_value(check_obj, "method", method, sizeof(method)) ==
            0 &&
        strcmp(method, "WIFI") == 0 &&
        parse_json_string_value(check_obj, "host", out_host, out_host_size) ==
            0 &&
        parse_json_string_value(check_obj, "port", port_str,
                                sizeof(port_str)) == 0) {
        *out_port = atoi(port_str);
        SST_print_log(
            "WIFI PEER: resolved from Auth plan (handshakeTransport WIFI) "
            "host=%s port=%d",
            out_host, *out_port);
        return;
    }
    snprintf(out_host, out_host_size, "%s", fallback_host);
    *out_port = ctx->config.entity_server_port_num;
    SST_print_log(
        "WIFI PEER: plan carries no WIFI address; using --wifi-peer fallback "
        "host=%s port=%d",
        out_host, *out_port);
}

// The locker to target when its ID is not scanned from its QR code (--scan-qr
// off, Camera not granted by Auth, or the scan failed; see qr_io.h).
static const char* const DEFAULT_LOCKER_ID = "net1.locker1";

int main(int argc, char* argv[]) {
    physical_options opts;
    physical_options_parse(argc, argv, 1, &opts);
    const char* comm_type = opts.comm_type;

    // The Auth-provisioned measurement Wi-Fi link is established after the
    // handshake, so a Wi-Fi handshake transport cannot bootstrap from it (its
    // credentials arrive only in the plan the handshake delivers). The
    // proximity check therefore runs TCP-first; this combination is rejected
    // rather than run a different way.
    if (physical_requires_wifi_rssi(&opts) && !strcmp(comm_type, "wifi")) {
        SST_print_error_exit(
            "--require-wifi-rssi uses a separate Auth-provisioned measurement "
            "link established after the handshake; use --comm_type tcp (not "
            "wifi).");
    }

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

    // Local checks can run before the handshake; cooperative checks must
    // wait until both entities have authenticated with the same session key.
    if (!execute_check(s_key_list->s_key[0].challenge, "HUMAN_PRESENCE")) {
        SST_print_error_exit("HUMAN_PRESENCE verification failed.");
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
    } else if (strcmp(comm_type, "wifi") == 0) {
        /* The same TCP handshake, routed over the direct Wi-Fi link to the
         * Locker's address on it, so the session runs on that link. Auth puts
         * that address in the WIFI handshake transport plan; --wifi-peer is the
         * fallback. */
        char wifi_host[INET_ADDRSTRLEN] = {0};
        int wifi_port = 0;
        resolve_wifi_peer_address(&s_key_list->s_key[0], ctx, opts.wifi_peer,
                                  wifi_host, sizeof(wifi_host), &wifi_port);
        int sock;
        if (connect_as_client(wifi_host, wifi_port, &sock, true) < 0) {
            SST_print_error_exit("Failed to connect to %s:%d over Wi-Fi.",
                                 wifi_host, wifi_port);
        }
        session_ctx =
            secure_connect_to_server_with_socket(&s_key_list->s_key[0], sock);
        if (session_ctx == NULL) {
            SST_print_error_exit(
                "Failed secure_connect_to_server_with_socket() over Wi-Fi.");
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
            "Unknown --comm_type '%s'. Expected tcp, wifi, ir, lifi, "
            "ultrasound, or bluetooth.",
            comm_type);
    }

    opts.co.local_name = ctx->config.name;
    opts.co.expected_peer = target_locker;

    // After the TCP handshake, join the Locker's Auth-provisioned measurement
    // Wi-Fi link (separate from the handshake): wait for the Locker's AP-ready
    // signal over the session, then connect the dedicated measurement socket.
    if (physical_requires_wifi_rssi(&opts) &&
        physical_wifi_measure_setup_robot(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the measurement Wi-Fi link.");
    }
    // BLE_RSSI with timing: connect the separate BLE L2CAP measurement link to
    // the locker (separate from the TCP handshake/control transport).
    if (physical_requires_ble_timing(&opts, session_ctx->s_key.challenge) &&
        physical_ble_measure_setup_robot(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the BLE measurement link.");
    }

    int co_passed =
        verify_cooperative(session_ctx, 1, &opts.co, &retrieve_evidence);
    physical_wifi_measure_cleanup(&opts);
    physical_ble_measure_cleanup(&opts);
    if (!co_passed) {
        SST_print_log("Robot: cooperative verification did not pass here.");
    }
    // The gate alone decides, over every check the plan requires.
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
