#!/usr/bin/env python3
# Continuous-stream QR scan for the robot's QR proximity check.
#
# Usage: qr_stream_scan.py <expected> <timeout_ms>
#
# Starts one rpicam-vid stream that writes frames into a private temporary
# directory and decodes the newest complete frame with zbarimg until the
# payload equals <expected> or <timeout_ms> elapses, so the camera does not
# restart for each attempt.
#
# Prints the matched payload (or the last decoded one on timeout) to stdout and
# exits 0 on match, 1 otherwise.
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import time

# Fixed exposure, gain, white balance and focus used on the reference setup to
# read a lit display; adjust them for another camera or display.
CAMERA_SETTINGS = ["--shutter", "8000", "--gain", "2.0", "--awbgains", "1.5,1.5",
                   "--denoise", "off", "--autofocus-mode", "manual",
                   "--lens-position", "0"]

expected = sys.argv[1] if len(sys.argv) > 1 else ""
timeout_ms = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
D = tempfile.mkdtemp(prefix="qrstream.")


def newest(dirpath):
    # The very last file may still be mid-write; prefer the last COMPLETE one.
    fs = sorted(glob.glob(dirpath + "/f*.jpg"))
    if len(fs) >= 2:
        return fs[-2]
    return fs[-1] if fs else None


def prune(dirpath, keep=4):
    fs = sorted(glob.glob(dirpath + "/f*.jpg"))
    for f in fs[:-keep]:
        try:
            os.remove(f)
        except OSError:
            pass


args = ["rpicam-vid", "-t", str(timeout_ms + 2000), "--codec", "mjpeg",
        "--segment", "1", "--width", "1280", "--height", "720",
        "--framerate", "20", "--nopreview", *CAMERA_SETTINGS,
        "-o", D + "/f%05d.jpg"]
p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)

t0 = time.time()
last = ""
matched = False
seen = None
try:
    while (time.time() - t0) * 1000 < timeout_ms:
        f = newest(D)
        if f and f != seen:
            seen = f
            r = subprocess.run(["zbarimg", "--quiet", "--raw", f],
                               capture_output=True)
            d = r.stdout.decode(errors="replace").strip()
            if d:
                last = d
                if d == expected:
                    matched = True
                    break
            prune(D)
        time.sleep(0.010)
finally:
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
    shutil.rmtree(D, ignore_errors=True)

sys.stdout.write(last)
sys.stdout.flush()
sys.exit(0 if matched else 1)
