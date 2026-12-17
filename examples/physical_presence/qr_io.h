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
 * system's temporary directory and writes its path to `path`. The camera and
 * display tools may run as root, so a fixed name in a shared directory could
 * be pre-created as a link by another user, and a $TMPDIR the caller owns
 * would let the caller swap the file before it is used. @return 0 or -1. */
static int qr_temp_file(const char* name, const char* suffix, char* path,
                        size_t n) {
    int len = snprintf(path, n, "%s/%s.XXXXXX%s", P_tmpdir, name, suffix);
    if (len < 0 || (size_t)len >= n) return -1;
    int fd = mkstemps(path, (int)strlen(suffix));
    if (fd < 0) return -1;
    close(fd);
    return 0;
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

#endif  // PHYSICAL_PRESENCE_QR_IO_H
