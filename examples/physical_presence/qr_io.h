#ifndef PHYSICAL_PRESENCE_QR_IO_H
#define PHYSICAL_PRESENCE_QR_IO_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../physical/physical_com/plan_json.h"
#include "../../src/c_common.h"

/* Camera QR scanning (robot) and framebuffer QR display (locker) for the
 * robot--locker discovery step, using command-line tools already on the Pi:
 *   scan:    rpicam-jpeg (capture) + zbarimg (decode)
 *   display: qrencode (render) + fbi (show on /dev/fb0)
 * These are Linux/Pi-only and fail gracefully (returning -1) elsewhere. */

/* True when Auth's plan grants `role` ("requester"/"target") the sensor `cap`,
 * read from the plan's effectiveCapabilities. This is how the robot confirms
 * Auth actually assigned it a camera before scanning. */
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

/* True when `s` is a non-empty entity name shorter than `capacity` made only of
 * characters safe in a shell argument and in a JSON string. */
static int qr_is_entity_name(const char* s, size_t capacity) {
    size_t n = s ? strlen(s) : 0;
    return n > 0 && n < capacity &&
           strspn(s,
                  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "0123456789._-") == n;
}

/* Creates an empty file with a unique name and the given suffix in the
 * temporary directory and writes its path to `path`. The camera and display
 * tools may run as root, so a fixed name in a shared directory could be
 * pre-created as a link by another user. Paths that are not safe inside a
 * single-quoted shell argument are refused. @return 0 or -1. */
static int qr_temp_file(const char* name, const char* suffix, char* path,
                        size_t n) {
    const char* dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = P_tmpdir;
    int len = snprintf(path, n, "%s/%s.XXXXXX%s", dir, name, suffix);
    if (len < 0 || (size_t)len >= n || strchr(path, '\'')) return -1;
    int fd = mkstemps(path, (int)strlen(suffix));
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

/* Captures one frame and decodes a QR holding an entity name, writing it to
 * `out` (capacity `n`). Retries a few times, since a single frame can miss.
 * @return 0 on success, -1 on error or when the code is not an entity name.
 */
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

/* Removes the last image qr_display_entity_id rendered. */
static char qr_display_image[256];
static void qr_display_cleanup(void) {
    if (qr_display_image[0]) unlink(qr_display_image);
    qr_display_image[0] = '\0';
}

/* Renders `id` as a QR and shows it on the framebuffer via fbi, detached so the
 * caller keeps running. fbi needs the framebuffer and the console VT, so the
 * locker runs as root (as the IR and LiFi mechanisms also require). The image
 * stays until the next one is rendered or the process exits.
 * @return 0 when the viewer was launched, -1 on error. */
static int qr_display_entity_id(const char* id) {
    static int cleanup_registered;
    char cmd[512];
    /* Entity names are controlled config values (e.g. net1.locker1); still,
     * keep this to simple identifier characters so it is safe inside the shell.
     */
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

#endif
