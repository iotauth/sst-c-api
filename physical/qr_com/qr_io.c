// QR: entity-name discovery and the PROXIMITY -> QR check. See qr_io.h.
#include "qr_io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../src/c_common.h"
#include "../physical_com/plan_json.h"
#include "../physical_com/session_ctl.h"

int qr_is_entity_name(const char* s, size_t capacity) {
    size_t n = s ? strlen(s) : 0;
    return n > 0 && n < capacity &&
           strspn(s,
                  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "0123456789._-") == n;
}

// Creates an empty file with a unique name and the given suffix in the
// system's temporary directory and writes its path to `path`. The camera and
// display tools may run as root, so a fixed name in a shared directory could
// be pre-created as a link by another user, and a $TMPDIR the caller owns
// would let the caller swap the file before it is used. @return 0 or -1.
static int qr_temp_file(const char* name, const char* suffix, char* path,
                        size_t n) {
    int len = snprintf(path, n, "%s/%s.XXXXXX%s", P_tmpdir, name, suffix);
    if (len < 0 || (size_t)len >= n) return -1;
    int fd = mkstemps(path, (int)strlen(suffix));
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

// Removes the last image qr_display_entity_id rendered.
static char qr_display_image[256];
static void qr_display_cleanup(void) {
    if (qr_display_image[0]) unlink(qr_display_image);
    qr_display_image[0] = '\0';
}

int qr_display_entity_id(const char* id) {
    static int cleanup_registered;
    char cmd[512];
    // Entity names are controlled config values (e.g. net1.locker1); still,
    // keep this to simple identifier characters so it is safe inside the shell.
    if (!qr_is_entity_name(id, MAX_ENTITY_NAME_LENGTH + 1)) {
        SST_print_error("QR display: refusing to render unexpected id '%s'.",
                        id ? id : "(null)");
        return -1;
    }
    if (!cleanup_registered) cleanup_registered = !atexit(qr_display_cleanup);
    qr_display_cleanup();
    if (qr_temp_file("locker_qr", ".png", qr_display_image,
                     sizeof(qr_display_image))) {
        qr_display_image[0] = '\0';
        SST_print_error("QR display: could not create the image file.");
        return -1;
    }
    snprintf(cmd, sizeof(cmd),
             "qrencode -o '%s' -s 20 -m 4 '%s' >/dev/null 2>&1",
             qr_display_image, id);
    if (system(cmd) != 0) {
        SST_print_error("QR display: qrencode failed for '%s'.", id);
        return -1;
    }
    system("pkill -x fbi >/dev/null 2>&1");
    snprintf(cmd, sizeof(cmd),
             "setsid fbi -T 1 -d /dev/fb0 --noverbose '%s' </dev/null "
             ">/dev/null 2>&1 &",
             qr_display_image);
    if (system(cmd) != 0) {
        SST_print_error("QR display: fbi failed (framebuffer/VT permission?).");
        return -1;
    }
    SST_print_log("QR display: showing '%s' on the framebuffer.", id);
    return 0;
}

int qr_scan_entity_id(char* out, size_t n) {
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

int qr_plan_config(const char* plan, unsigned* timeout_ms) {
    plan_json j;
    int params;
    if (!timeout_ms) return -1;
    int rc = plan_check(plan, "PROXIMITY", "QR", "MUTUAL", &j, &params);
    if (rc != 1) return rc;
    long timeout = 20000;  // default if the plan omits timeout_ms
    int field = plan_json_field(&j, params, "timeout_ms");
    if (params < -1 || (params >= 0 && j.t[params].type != '{') ||
        (field != -1 && plan_json_int(&j, field, 1, 120000, &timeout)))
        return -1;
    *timeout_ms = (unsigned)timeout;
    return 1;
}

// The run result (1 pass, 0 completed without passing, -1 aborted) and its
// observation interval, as freshness evidence.
static void qr_set_evidence(physical_evidence* ev, int rc, uint64_t t0,
                            uint64_t t1) {
    ev->complete = rc >= 0;
    ev->local_pass = rc == 1;
    ev->observation_time_known = t0 != 0 && t1 != 0;
    ev->observed_not_before_us = t0;
    ev->collection_completed_us = t1;
}

#define PHYS_QR_PREFIX {'Q', 'R', 'C'}
#define PHYS_QR_VERDICT_PREFIX {'Q', 'R', 'V'}
#define PHYS_QR_HEX_LEN 16  // 8 random bytes, hex-encoded
// The stream scanner next to this file. The example's CMakeLists.txt sets its
// absolute path; the fallback is relative to examples/physical_presence/build.
#ifndef QR_STREAM_SCAN
#define QR_STREAM_SCAN "../../../physical/qr_com/qr_stream_scan.py"
#endif
// How much longer than the scan timeout the locker waits for the verdict:
// the robot's camera start-up and shutdown.
#define PHYS_QR_VERDICT_SLACK_MS 10000
int qr_proximity_run(SST_session_ctx_t* session, int initiator,
                     unsigned timeout_ms, physical_evidence* ev) {
    static const unsigned char prefix[] = PHYS_QR_PREFIX;
    static const unsigned char verdict_prefix[] = PHYS_QR_VERDICT_PREFIX;
    unsigned char verdict[sizeof(verdict_prefix) + 1];
    if (session->sock < 0) {
        SST_print_error("QR: needs the TCP SST session; use --comm_type tcp.");
        return -1;
    }
    if (!initiator) {
        // Locker (responder): receive the robot's fresh nonce, display it as
        // a QR, and wait for the robot's verdict.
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
        qr_set_evidence(ev, pass, t0, t1);
        return pass;
    }
    // Robot (initiator): generate a fresh nonce, send it to the locker, then
    // wait until that exact code appears on the display in front of the
    // camera.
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
    // qr_stream_scan.py keeps one camera stream running and decodes its
    // frames until the code equals the nonce or the plan's timeout expires,
    // so the camera does not restart for each attempt.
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
    qr_set_evidence(ev, match ? 1 : 0, t0, t1);
    memcpy(verdict, verdict_prefix, sizeof(verdict_prefix));
    verdict[sizeof(verdict_prefix)] = match ? 1 : 0;
    if (session_ctl_send(session, verdict, sizeof(verdict))) {
        SST_print_error("QR: failed to send the verdict to the locker.");
        return -1;
    }
    return match ? 1 : 0;
}
