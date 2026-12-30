#ifndef SST_PHYSICAL_QR_IO_H
#define SST_PHYSICAL_QR_IO_H

#include <stddef.h>

#include "../../src/c_api.h"
#include "../physical_com/freshness.h"

// QR codes between a robot and a locker, with command-line tools on the Pi:
//   scan:    rpicam-jpeg or rpicam-vid (capture) + zbarimg (decode)
//   display: qrencode (render) + fbi (show on /dev/fb0)
// They are Linux/Pi only and fail (returning -1) elsewhere.
//
// Two uses:
// - Discovery: the locker shows its entity name, and the robot scans it to
//   learn which locker to ask Auth for.
// - PROXIMITY -> QR: the robot sends a fresh nonce over the authenticated SST
//   session, the locker shows it, and the robot scans it with its camera and
//   passes only when the decoded payload equals the nonce. The robot then sends
//   its verdict over the session: the locker cannot observe the scan, so it
//   takes the robot's authenticated verdict as its own evidence. There is no
//   response deadline, so the check does not by itself resist a relay that
//   re-renders the code on a distant display.

// True when `s` is a non-empty entity name shorter than `capacity` made only of
// characters safe in a shell argument and in a JSON string.
int qr_is_entity_name(const char* s, size_t capacity);

// Renders `id` as a QR and shows it on the framebuffer via fbi, detached so the
// caller keeps running. fbi needs the framebuffer and the console VT, so the
// locker runs as root (as the IR and LiFi mechanisms also require). The image
// stays until the next one is rendered or the process exits.
// @return 0 when the viewer was launched, -1 on error.
int qr_display_entity_id(const char* id);

// Captures one frame and decodes a QR holding an entity name, writing it to
// `out` (capacity `n`). Retries a few times, since a single frame can miss.
// @return 0 on success, -1 on error or when the code is not an entity name.
int qr_scan_entity_id(char* out, size_t n);

// 1: PROXIMITY selects QR (*timeout_ms filled: how long the robot scans,
// 20000 when the plan omits timeout_ms); 0: absent/not required or DUMMY;
// -1: malformed or another method.
int qr_plan_config(const char* plan, unsigned* timeout_ms);

// Runs the QR proximity check over session->sock; the initiator is the robot.
// Fills *ev with the result and its observation interval: the robot's runs from
// sending the nonce to validating the scan, the locker's from receiving the
// nonce to receiving the verdict. @return 1 pass, 0 completed without passing,
// -1 aborted.
int qr_proximity_run(SST_session_ctx_t* session, int initiator,
                     unsigned timeout_ms, physical_evidence* ev);

#endif  // SST_PHYSICAL_QR_IO_H
