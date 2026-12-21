#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../physical/qr_com/qr_io.h"
#include "../../physical/temp_sensor_com/temp_sensor.h"
#include "../../src/c_api.h"
#include "physical_options.h"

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

// Tells the robot that the Wi-Fi measurement socket is listening (WRDY).
// @return 0 or -1.
static int physical_wifi_send_ready(SST_session_ctx_t* session) {
    unsigned char msg[] = PHYS_WIFI_READY_PREFIX;
    return session_ctl_send(session, msg, sizeof(msg));
}

// Locker: after the handshake, start the measurement AP with the Auth-provided
// credentials, listen, signal the robot, and accept its measurement socket.
// Sets o->co.wifi_measure_sock. @return 0 or -1.
static int physical_wifi_measure_setup_locker(physical_options* o,
                                              SST_session_ctx_t* session) {
    wifi_measure_cfg cfg;
    if (physical_wifi_measure_parse(session->s_key.challenge, NULL,
                                    o->wifi_measure_port, &cfg)) {
        SST_print_error(
            "WIFI RSSI: plan has no measurement Wi-Fi credentials.");
        return -1;
    }
    if (!o->wifi_link_script) {
        SST_print_error("WIFI RSSI: no --wifi-link-script to start the AP.");
        return -1;
    }
    SST_print_log("WIFI RSSI: starting measurement AP (ssid=%s) via %s",
                  cfg.ssid, o->wifi_link_script);
    int up = wifi_measure_link_up(o->wifi_link_script, o->co.wifi_iface, 1,
                                  o->wifi_link_minutes, cfg.ssid, cfg.password);
    memset(cfg.password, 0, sizeof(cfg.password));
    if (up) {
        SST_print_error("WIFI RSSI: failed to start the measurement AP.");
        return -1;
    }
    int serv = -1;
    if (wifi_measure_listen(o->co.wifi_iface, cfg.port, &serv)) {
        SST_print_error("WIFI RSSI: failed to listen on %s:%d.",
                        o->co.wifi_iface, cfg.port);
        return -1;
    }
    SST_print_log(
        "WIFI RSSI: measurement link listening on %s:%d; signaling "
        "the robot.",
        o->co.wifi_iface, cfg.port);
    if (physical_wifi_send_ready(session)) {
        SST_print_error("WIFI RSSI: failed to send the AP-ready signal.");
        close(serv);
        return -1;
    }
    char peer_ip[16];
    int msock = wifi_measure_accept(serv, PHYS_MEASURE_LINK_WAIT_MS, peer_ip,
                                    sizeof(peer_ip));
    close(serv);
    if (msock < 0) {
        SST_print_error("WIFI RSSI: failed to accept the measurement link.");
        return -1;
    }
    SST_print_log("WIFI RSSI: measurement link accepted from %s", peer_ip);
    o->co.wifi_measure_sock = msock;
    return 0;
}

#ifdef HAVE_BT_TRANSPORT
static int physical_ble_send_ready(SST_session_ctx_t* session) {
    unsigned char msg[] = PHYS_BLE_READY_PREFIX;
    return session_ctl_send(session, msg, sizeof(msg));
}
#endif

// Locker: signal the robot over the control session, then advertise and accept
// the BLE L2CAP measurement link. Sets o->co.ble_measure_sock. @return 0/-1.
static int physical_ble_measure_setup_locker(physical_options* o,
                                             SST_session_ctx_t* session) {
#ifndef HAVE_BT_TRANSPORT
    (void)o;
    (void)session;
    SST_print_error("BLE timing needs BlueZ support (HAVE_BT_TRANSPORT).");
    return -1;
#else
    SST_print_log(
        "BLE RSSI: advertising BLE L2CAP measurement link on PSM 0x%02x; "
        "signaling the robot.",
        o->co.ble_timing_psm);
    if (physical_ble_send_ready(session)) {
        SST_print_error("BLE RSSI: failed to send the BLE-ready signal.");
        return -1;
    }
    int sock = bt_link_accept(o->co.ble_timing_psm, PHYS_MEASURE_LINK_WAIT_MS);
    if (sock < 0) {
        SST_print_error("BLE RSSI: failed to accept the BLE measurement link.");
        return -1;
    }
    SST_print_log("BLE RSSI: BLE measurement link accepted.");
    o->co.ble_measure_sock = sock;
    return 0;
#endif
}

// Listens on the given TCP port and accepts one incoming connection.
// @param serv_sock Receives the listening socket, so the caller can close it.
// @return The accepted client socket, or -1 on error.
static int accept_tcp_connection(int port, int* serv_sock) {
    struct sockaddr_in serv_addr, clnt_addr;
    socklen_t clnt_addr_size;
    *serv_sock = socket(PF_INET, SOCK_STREAM, 0);
    if (*serv_sock == -1) {
        SST_print_error("socket() error in %s", __FILE__);
        return -1;
    }
    int on = 1;
    if (setsockopt(*serv_sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
        SST_print_error("socket option set error");
        return -1;
    }
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    serv_addr.sin_port = htons(port);

    if (bind(*serv_sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) ==
        -1) {
        SST_print_error("bind() error in %s", __FILE__);
        return -1;
    }

    if (listen(*serv_sock, 5) == -1) {
        SST_print_error("listen() error in %s", __FILE__);
        return -1;
    }

    SST_print_log("Locker server listening on port %d (TCP)...", port);

    clnt_addr_size = sizeof(clnt_addr);
    int clnt_sock =
        accept(*serv_sock, (struct sockaddr*)&clnt_addr, &clnt_addr_size);
    if (clnt_sock == -1) {
        SST_print_error("accept() error in %s", __FILE__);
        return -1;
    }
    return clnt_sock;
}

// True when the key's plan names `action` as the action it was issued for.
// Auth adds the action to the plan of every action request.
static int plan_names_action(const char* plan, const char* action) {
    plan_json j;
    return plan_json_parse(plan, &j) == 0 &&
           plan_json_is(&j, plan_json_field(&j, 0, "action"), action);
}

int main(int argc, char* argv[]) {
    const int PORT_NUM = 21100;
    physical_options opts;
    physical_options_parse(argc, argv, 0, &opts);
    const char* comm_type = opts.comm_type;

    // Initialize SST context for Locker. This is used to talk to Auth over
    // TCP regardless of --comm_type: only the handshake/communication with
    // the robot itself is affected by that choice.
    SST_ctx_t* ctx = init_SST(opts.config_path);
    if (ctx == NULL) {
        SST_print_error_exit("init_SST() failed.");
    }

    // Show this locker's own ID as a QR on the framebuffer, so the robot's
    // camera can scan it to discover the target before requesting the session.
    if (opts.show_qr) {
        qr_display_entity_id(ctx->config.name);
    }

    int serv_sock = -1;
    int clnt_sock = -1;
    session_key_list_t* s_key_list = init_empty_session_key_list();
    SST_session_ctx_t* session_ctx = NULL;

    if (strcmp(comm_type, "tcp") == 0) {
        clnt_sock = accept_tcp_connection(PORT_NUM, &serv_sock);
        if (clnt_sock == -1) {
            SST_print_error_exit("Failed accept_tcp_connection().");
        }
        session_ctx = server_secure_comm_setup(ctx, clnt_sock, s_key_list);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed server_secure_comm_setup().");
        }
    } else if (strcmp(comm_type, "ultrasound") == 0) {
#ifdef HAVE_GGWAVE_TRANSPORT
        session_ctx = server_secure_comm_setup_via_ggwave(
            ctx, opts.co.mic_device, opts.co.spk_device, s_key_list);
        if (session_ctx == NULL) {
            SST_print_error_exit(
                "Failed server_secure_comm_setup_via_ggwave().");
        }
        SST_print_log(
            "Locker: GGWAVE handshake with Robot succeeded. (Ongoing secure "
            "messaging over ultrasound is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no ggwave/ALSA support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type ultrasound.");
#endif
    } else if (strcmp(comm_type, "ir") == 0) {
#ifdef HAVE_IR_TRANSPORT
        session_ctx = server_secure_comm_setup_via_ir(ctx, s_key_list);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed server_secure_comm_setup_via_ir().");
        }
        SST_print_log(
            "Locker: IR handshake with Robot succeeded. (Ongoing secure "
            "messaging over IR is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no pigpio/IR support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type ir.");
#endif
    } else if (strcmp(comm_type, "lifi") == 0) {
#ifdef HAVE_LIFI_TRANSPORT
        session_ctx = server_secure_comm_setup_via_lifi(ctx, s_key_list);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed server_secure_comm_setup_via_lifi().");
        }
        SST_print_log(
            "Locker: LiFi handshake with Robot succeeded. (Ongoing secure "
            "messaging over LiFi is not implemented yet in this demo.)");
#else
        SST_print_error_exit(
            "This build has no pigpio/LiFi support (Linux only). Rebuild on "
            "the Raspberry Pi to use --comm_type lifi.");
#endif
    } else if (strcmp(comm_type, "bluetooth") == 0) {
#ifdef HAVE_BT_TRANSPORT
        session_ctx = server_secure_comm_setup_via_bt(ctx, s_key_list);
        if (session_ctx == NULL) {
            SST_print_error_exit("Failed server_secure_comm_setup_via_bt().");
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

    // The robot may name this locker as the target of any action its policy
    // allows, so open only for a key issued for RETRIEVE_ITEM.
    if (!plan_names_action(session_ctx->s_key.challenge, "RETRIEVE_ITEM")) {
        SST_print_error_exit(
            "LOCKER_OPEN denied: the session key was not issued for "
            "RETRIEVE_ITEM.");
    }

    // The plan is the requester's operation plan, carried by the session
    // key; the Locker checks its own evidence for every check it requires
    // before its own action, LOCKER_OPEN.
    action_evidence open_evidence;
    if (action_evidence_init(&open_evidence, "LOCKER_OPEN",
                             &session_ctx->s_key)) {
        SST_print_error_exit("Failed to start LOCKER_OPEN evidence.");
    }
    opts.co.local_name = ctx->config.name;
    opts.co.expected_peer = NULL;

    // After the handshake, start the Auth-provisioned measurement Wi-Fi AP,
    // signal the robot over the session, and accept its measurement socket
    // (separate from the handshake).
    if (physical_plan_needs_wifi_link(session_ctx->s_key.challenge) &&
        physical_wifi_measure_setup_locker(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the measurement Wi-Fi link.");
    }
    // BLE_RSSI with timing: advertise/accept the separate BLE L2CAP measurement
    // link and signal the robot (separate from the TCP handshake/control).
    if (physical_plan_needs_ble_link(session_ctx->s_key.challenge) &&
        physical_ble_measure_setup_locker(&opts, session_ctx)) {
        SST_print_error_exit("Failed to set up the BLE measurement link.");
    }

    int co_passed =
        cooperative_check_run(session_ctx, 0, &opts.co, &open_evidence);
    physical_wifi_measure_cleanup(&opts);
    physical_ble_measure_cleanup(&opts);
    if (!co_passed) {
        // A --require-<method> run stops here; otherwise the gate decides.
        if (opts.co.require_method)
            SST_print_error_exit(
                "LOCKER_OPEN: cooperative verification failed with %s "
                "required.",
                opts.co.require_method);
        SST_print_log("Locker: cooperative verification did not pass here.");
    }
    // Target-local verification: the locker owns the thermometer (ESP32 on its
    // USB serial), so it enforces TEMPERATURE_CHECK itself before opening. Auth
    // provisions the threshold in the plan but keeps it out of requiredChecks,
    // so this does not burden the sensor-less requester. Fail-closed. The
    // same holds for HUMIDITY_CHECK (same ESP32 stream).
    if (!temp_sensor_verify_temperature(session_ctx->s_key.challenge,
                                        opts.temp_dev)) {
        SST_print_error_exit(
            "LOCKER_OPEN denied: temperature local verification failed.");
    }
    if (!temp_sensor_verify_humidity(session_ctx->s_key.challenge,
                                     opts.temp_dev)) {
        SST_print_error_exit(
            "LOCKER_OPEN denied: humidity local verification failed.");
    }

    physical_action_gate(&session_ctx->s_key, "LOCKER_OPEN", &open_evidence);

    if (session_ctx != NULL && physical_options_has_socket(&opts)) {
        pthread_t thread;
        pthread_create(&thread, NULL, &receive_thread_read_one_each,
                       (void*)session_ctx);
        sleep(1);

        int msg =
            send_secure_message("Locker: Hello Robot!",
                                strlen("Locker: Hello Robot!"), session_ctx);
        if (msg < 0) {
            SST_print_error_exit("Failed send_secure_message().");
        }
        sleep(2);

        pthread_cancel(thread);
        pthread_join(thread, NULL);
        SST_print_log("Locker: Finished secure communication with Robot.");
    }
    if (session_ctx != NULL) {
        free_session_ctx(session_ctx);
    }

    free_session_key_list_t(s_key_list);
    if (clnt_sock != -1) close(clnt_sock);
    if (serv_sock != -1) close(serv_sock);
    free_SST_ctx_t(ctx);

    return 0;
}
