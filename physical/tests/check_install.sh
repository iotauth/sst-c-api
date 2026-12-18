#!/usr/bin/env bash
# Checks that the physical-check modules and what they depend on are installed.
#
#   physical/tests/check_install.sh [--hw] [module ...]
#
# Without arguments every module is checked. For each module it reports
#   build  whether its code compiled into robot/locker (examples/physical_presence),
#   deps   the libraries, tools and Python packages it needs at run time,
#   smoke  a short run that needs no peer: the unit tests, a QR encode/decode
#          round trip, the person detector on a blank image, and so on.
# With --hw it also opens the local hardware (GPIO, sound cards, camera,
# Bluetooth adapter, Wi-Fi interface, serial devices). --hw for ir/lifi must run
# as root. Nothing is sent to a peer and no link is brought up.
#
# Modules: core ir lifi ultrasound ambient_audio bluetooth wifi uwb qr
#          human_presence temperature
#
# Device settings (defaults are the robot/locker defaults):
#   MIC=plughw:1,0 SPK=plughw:2,0     sound cards (--mic/--spk; ambient audio uses MIC)
#   LIFI_TX_GPIO=23 LIFI_RX_GPIO=22   LiFi pins (BCM); IR is fixed at TX 27 / RX 14
#   WIFI_IFACE=wlan1                  Wi-Fi measurement interface
#   UWB_DEV=<auto>                    UWB board serial port
#   TEMP_DEV=/dev/ttyUSB0             ESP32 thermometer serial port
#   BUILD_DIR=physical/tests/build    where the check builds
#   PHYSICAL_PYTHON=physical/python   where ambient_audio and human_presence live
#
# Exit status is 1 if any check failed. Missing hardware is a WARN, not a FAIL.

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BUILD=${BUILD_DIR:-$HERE/build}
EXAMPLE=$ROOT/examples/physical_presence
PHYSICAL_PYTHON=${PHYSICAL_PYTHON:-$ROOT/physical/python}
[ -d "$PHYSICAL_PYTHON" ] && PHYSICAL_PYTHON=$(cd "$PHYSICAL_PYTHON" && pwd)
MIC=${MIC:-plughw:1,0}
SPK=${SPK:-plughw:2,0}
LIFI_TX_GPIO=${LIFI_TX_GPIO:-23}
LIFI_RX_GPIO=${LIFI_RX_GPIO:-22}
WIFI_IFACE=${WIFI_IFACE:-wlan1}
TEMP_DEV=${TEMP_DEV:-/dev/ttyUSB0}

ALL_MODULES="core ir lifi ultrasound ambient_audio bluetooth wifi uwb qr human_presence temperature"
HW=0
MODULES=""
for arg in "$@"; do
    case "$arg" in
    --hw) HW=1 ;;
    -h | --help)
        sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        case " $ALL_MODULES " in
        *" $arg "*) MODULES="$MODULES $arg" ;;
        *)
            echo "Unknown module: $arg (modules: $ALL_MODULES)" >&2
            exit 2
            ;;
        esac
        ;;
    esac
done
MODULES=${MODULES:-$ALL_MODULES}

LINUX=0
[ "$(uname -s)" = Linux ] && LINUX=1
ROOT_USER=0
[ "$(id -u)" = 0 ] && ROOT_USER=1
FAILED=0
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass() { printf '  [PASS] %s\n' "$1"; }
warn() { printf '  [WARN] %s\n' "$1"; }
skip() { printf '  [SKIP] %s\n' "$1"; }
fail() {
    printf '  [FAIL] %s\n' "$1"
    FAILED=1
}
# fail plus an install hint on the next line.
need() {
    fail "$1"
    printf '         install: %s\n' "$2"
}
have() { command -v "$1" >/dev/null 2>&1; }
cmd_check() { # cmd_check <command> <install hint>
    if have "$1"; then pass "$1"; else need "$1 not found" "$2"; fi
}
linux_only() {
    [ $LINUX = 1 ] && return 0
    skip "Linux only (this is $(uname -s))"
    return 1
}
# Did examples/physical_presence configure this optional part in?
enabled() { grep -q "$1" "$BUILD/configure.log" 2>/dev/null; }
build_check() { # build_check <configure message> <what> <install hint>
    if [ $BUILD_OK != 1 ]; then
        fail "build: robot/locker did not build (see core)"
    elif enabled "$1"; then
        pass "build: $2 compiled into robot/locker"
    else
        need "build: $2 not compiled in (dependency not found at configure time)" "$3"
    fi
}
python_check() { # python_check <module> <install hint>
    if PYTHONPATH="$PHYSICAL_PYTHON" python3 -c "import $1" 2>/dev/null; then
        pass "python3 module $1"
    else
        need "python3 cannot import $1" "$2"
    fi
}
alsa_open() { # alsa_open <capture|playback> <device>
    if [ "$1" = capture ]; then
        arecord -q -D "$2" -f S16_LE -c 1 -r 48000 -d 1 "$TMP/rec.wav" 2>"$TMP/alsa.err"
    else
        aplay -q -D "$2" -f S16_LE -c 1 -r 48000 -d 1 /dev/zero 2>"$TMP/alsa.err"
    fi
}
hw_sound() { # hw_sound <capture|playback> <device> <env var>
    if alsa_open "$1" "$2"; then
        pass "hw: $1 on $2"
    else
        warn "hw: cannot open $2 for $1 ($(head -1 "$TMP/alsa.err")); set $3"
    fi
}
camera_check() {
    if ! have rpicam-hello; then
        warn "hw: rpicam-hello not found, camera not checked"
    elif rpicam-hello --list-cameras 2>&1 | grep -q '^[0-9] :'; then
        pass "hw: camera detected"
    else
        warn "hw: no camera detected (rpicam-hello --list-cameras)"
    fi
}

# Builds sst-physical, its unit tests and robot/locker once, for every module.
BUILD_OK=0
build_all() {
    mkdir -p "$BUILD"
    local openssl=()
    if [ $LINUX = 0 ] && have brew && brew --prefix openssl@3 >/dev/null 2>&1; then
        openssl=(-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)")
    fi
    if ! have cmake; then
        need "cmake not found" "sudo apt-get install -y build-essential cmake libssl-dev"
        return
    fi
    # ${a[@]+...}: bash before 4.4 treats an empty array as unset under set -u.
    if ! cmake -S "$EXAMPLE" -B "$BUILD" ${openssl[@]+"${openssl[@]}"} >"$BUILD/configure.log" 2>&1; then
        need "configure failed; last lines of $BUILD/configure.log:" \
            "sudo apt-get install -y build-essential cmake libssl-dev"
        tail -5 "$BUILD/configure.log" | sed 's/^/         /'
        return
    fi
    if ! cmake --build "$BUILD" -j "$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" \
        >"$BUILD/build.log" 2>&1; then
        fail "build failed; errors in $BUILD/build.log:"
        grep -m 5 -E 'error' "$BUILD/build.log" | sed 's/^/         /'
        return
    fi
    BUILD_OK=1
    pass "build: sst-physical, unit tests, robot and locker"
}

check_core() {
    build_all
    [ $BUILD_OK = 1 ] || return
    if (cd "$BUILD" && ctest --output-on-failure >"$BUILD/ctest.log" 2>&1); then
        pass "smoke: unit tests ($(grep 'tests passed' "$BUILD/ctest.log" | tail -1))"
    else
        fail "smoke: unit tests failed; see $BUILD/ctest.log"
        grep -E 'Failed|\*\*\*' "$BUILD/ctest.log" | head -5 | sed 's/^/         /'
    fi
}

# Initializes pigpio and reads the given pins. Needs root and no running pigpiod.
gpio_probe() { # gpio_probe <label> <tx> <rx>
    cat >"$TMP/gpio_probe.c" <<'EOF'
#include <pigpio.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char** argv) {
    gpioCfgSetInternals(gpioCfgGetInternals() | PI_CFG_NOSIGHANDLER);
    if (gpioInitialise() < 0) return 1;
    printf("hardware revision %x", gpioHardwareRevision());
    for (int i = 1; i < argc; i++)
        printf(", GPIO%s=%d", argv[i], gpioRead(atoi(argv[i])));
    printf("\n");
    gpioTerminate();
    return 0;
}
EOF
    if ! cc -o "$TMP/gpio_probe" "$TMP/gpio_probe.c" -lpigpio -lrt -pthread 2>"$TMP/cc.err"; then
        fail "hw: cannot compile against pigpio ($(head -1 "$TMP/cc.err"))"
        return
    fi
    if "$TMP/gpio_probe" "$2" "$3" >"$TMP/gpio.out" 2>&1; then
        pass "hw: pigpio started ($(tail -1 "$TMP/gpio.out"); TX=$2 RX=$3)"
    else
        local msg
        msg=$(tr -s '\n' ' ' <"$TMP/gpio.out" | cut -c 1-160)
        fail "hw: gpioInitialise() failed: ${msg:-(no output)}"
        printf '         (run as root, stop pigpiod, and use a Pi 4 or earlier)\n'
    fi
}

check_gpio_module() { # check_gpio_module <name> <tx> <rx>
    linux_only || return
    build_check "building --comm_type $1 support" "pigpio $1 transport" \
        "git clone https://github.com/joan2937/pigpio.git && cd pigpio && make && sudo make install"
    if [ $HW = 1 ]; then
        if [ $ROOT_USER = 1 ]; then gpio_probe "$1" "$2" "$3"; else skip "hw: run as root (sudo) to open GPIO"; fi
    fi
}
check_ir() { check_gpio_module ir 27 14; }
check_lifi() { check_gpio_module lifi "$LIFI_TX_GPIO" "$LIFI_RX_GPIO"; }

check_ultrasound() {
    linux_only || return
    if [ -f "$ROOT/physical/ultrasonic_com/ggwave/CMakeLists.txt" ]; then
        pass "ggwave source at physical/ultrasonic_com/ggwave"
    else
        need "ggwave source missing" \
            "git clone https://github.com/ggerganov/ggwave.git $ROOT/physical/ultrasonic_com/ggwave"
    fi
    build_check "ggwave/ALSA found" "ggwave/ALSA ultrasound transport" \
        "sudo apt-get install -y libasound2-dev g++ (and the ggwave source above)"
    cmd_check arecord "sudo apt-get install -y alsa-utils"
    if [ $HW = 1 ] && have arecord; then
        hw_sound capture "$MIC" MIC
        hw_sound playback "$SPK" SPK
    fi
}

check_ambient_audio() {
    linux_only || return
    build_check "Building AMBIENT_AUDIO support" "ambient-audio device layer" "(Linux only)"
    cmd_check arecord "sudo apt-get install -y alsa-utils"
    if [ ! -d "$PHYSICAL_PYTHON/ambient_audio" ]; then
        fail "ambient_audio tool not found at $PHYSICAL_PYTHON (set PHYSICAL_PYTHON)"
        return
    fi
    python_check numpy "pip install -r $PHYSICAL_PYTHON/ambient_audio/requirements.txt"
    python_check scipy "pip install -r $PHYSICAL_PYTHON/ambient_audio/requirements.txt"
    if (cd "$PHYSICAL_PYTHON" && PYTHONPATH=. python3 -m unittest ambient_audio.tests.test_similarity \
        >"$TMP/aa.log" 2>&1); then
        pass "smoke: ambient_audio similarity tests"
    else
        fail "smoke: ambient_audio similarity tests: $(tail -1 "$TMP/aa.log")"
    fi
    [ $HW = 1 ] && have arecord && hw_sound capture "$MIC" MIC
}

check_bluetooth() {
    linux_only || return
    build_check "BlueZ found" "BlueZ Bluetooth transport and BLE RSSI" \
        "sudo apt-get install -y libbluetooth-dev bluez"
    if ls /sys/class/bluetooth/hci* >/dev/null 2>&1; then
        pass "hw: Bluetooth adapter $(basename "$(ls -d /sys/class/bluetooth/hci* | head -1)")"
    else
        warn "hw: no Bluetooth adapter (/sys/class/bluetooth/hci*)"
        return
    fi
    if [ $HW = 1 ]; then
        if ! have bluetoothctl; then
            warn "hw: bluetoothctl not found (sudo apt-get install -y bluez)"
        elif bluetoothctl show 2>/dev/null | grep -q 'Powered: yes'; then
            pass "hw: adapter powered"
        else
            warn "hw: adapter not powered (bluetoothctl power on; rfkill unblock bluetooth)"
        fi
    fi
}

check_wifi() {
    linux_only || return
    pass "build: Wi-Fi RSSI reader is always compiled"
    for c in /usr/sbin/iw /usr/bin/ping; do
        if [ -x "$c" ]; then pass "$c"; else need "$c not found (path is fixed)" "sudo apt-get install -y iw iputils-ping"; fi
    done
    cmd_check hostapd "sudo apt-get install -y hostapd   (locker / access point)"
    cmd_check wpa_supplicant "sudo apt-get install -y wpasupplicant   (robot / station)"
    cmd_check nmcli "sudo apt-get install -y network-manager"
    cmd_check systemd-run "(systemd; used for the link's auto-down timer)"
    if [ -e "/sys/class/net/$WIFI_IFACE" ]; then
        pass "hw: interface $WIFI_IFACE"
        if [ $HW = 1 ] && [ -x /usr/sbin/iw ]; then
            if /usr/sbin/iw dev "$WIFI_IFACE" info >/dev/null 2>&1; then
                pass "hw: iw dev $WIFI_IFACE info"
            else
                warn "hw: iw cannot query $WIFI_IFACE (not a wireless interface?)"
            fi
        fi
    else
        warn "hw: no interface $WIFI_IFACE (plug in the USB dongle or set WIFI_IFACE)"
    fi
}

serial_check() { # serial_check <label> <device or empty> <env var>
    if [ -z "$2" ] || [ ! -e "$2" ]; then
        warn "hw: no $1 serial device${2:+ at $2} (plug it in or set $3)"
    elif [ -r "$2" ] && [ -w "$2" ]; then
        pass "hw: $1 at $2"
    else
        warn "hw: $2 not readable/writable (sudo usermod -aG dialout \$USER, then log in again)"
    fi
}

check_uwb() {
    linux_only || return
    pass "build: UWB serial CLI driver is always compiled"
    local dev=${UWB_DEV:-$(ls /dev/serial/by-id/usb-Nordic_Semiconductor_nRF52_USB_Product_* 2>/dev/null | head -1)}
    serial_check "UWB board (DWM3001CDK)" "$dev" UWB_DEV
}

check_qr() {
    cmd_check qrencode "sudo apt-get install -y qrencode   (locker)"
    cmd_check zbarimg "sudo apt-get install -y zbar-tools   (robot)"
    if have qrencode && have zbarimg; then
        local text="sst-qr-check-$$"
        if qrencode -o "$TMP/qr.png" "$text" && [ "$(zbarimg --quiet --raw "$TMP/qr.png" 2>/dev/null)" = "$text" ]; then
            pass "smoke: QR encode/decode round trip"
        else
            fail "smoke: QR encode/decode round trip"
        fi
    fi
    linux_only || return
    cmd_check fbi "sudo apt-get install -y fbi   (locker display)"
    cmd_check rpicam-vid "sudo apt-get install -y rpicam-apps   (Raspberry Pi OS; robot camera)"
    [ $HW = 1 ] && camera_check
}

check_human_presence() {
    if [ ! -d "$PHYSICAL_PYTHON/human_presence" ]; then
        fail "human_presence tool not found at $PHYSICAL_PYTHON (set PHYSICAL_PYTHON)"
        return
    fi
    python_check cv2 "sudo apt-get install -y python3-opencv"
    local models=$PHYSICAL_PYTHON/human_presence/models
    if [ -f "$models/MobileNetSSD_deploy.prototxt" ] && [ -f "$models/MobileNetSSD_deploy.caffemodel" ]; then
        pass "MobileNet-SSD model files"
    else
        need "model files missing in $models" "see $PHYSICAL_PYTHON/human_presence/README.md (Setup)"
        return
    fi
    if PYTHONPATH="$PHYSICAL_PYTHON" python3 -c \
        "import cv2, numpy; cv2.imwrite('$TMP/blank.jpg', numpy.zeros((300, 300, 3), numpy.uint8))" 2>/dev/null &&
        PYTHONPATH="$PHYSICAL_PYTHON" python3 -m human_presence --image "$TMP/blank.jpg" 2>/dev/null |
        grep -q '^PERSON present=0'; then
        pass "smoke: detector reports no person on a blank image"
    else
        fail "smoke: detector did not run on a blank image"
    fi
    if [ $HW = 1 ] && linux_only; then
        local line
        line=$(PYTHONPATH="$PHYSICAL_PYTHON" python3 -m human_presence --capture 2>/dev/null | grep '^PERSON')
        if [ -n "$line" ]; then pass "hw: camera capture + detect ($line)"; else warn "hw: camera capture failed"; fi
    fi
}

check_temperature() {
    linux_only || return
    pass "build: thermometer reader is always compiled"
    serial_check "ESP32 thermometer" "$TEMP_DEV" TEMP_DEV
    if [ $HW = 1 ] && [ -r "$TEMP_DEV" ] && have stty; then
        stty -F "$TEMP_DEV" 115200 raw -echo 2>/dev/null
        local line
        line=$(timeout 3 grep -a -m 1 'TEMP=' "$TEMP_DEV" 2>/dev/null)
        if [ -n "$line" ]; then pass "hw: read \"$(echo "$line" | tr -d '\r')\""; else warn "hw: no TEMP= line within 3 s"; fi
    fi
}

echo "Physical module check ($(uname -s), hardware checks $([ $HW = 1 ] && echo on || echo off))"
# Every module's build check reads the core build, so core always runs first.
ORDERED=core
for m in $MODULES; do [ "$m" = core ] || ORDERED="$ORDERED $m"; done
MODULES=$ORDERED
for m in $MODULES; do
    echo "$m"
    "check_$m"
done
if [ $FAILED = 1 ]; then
    echo "Some checks failed."
    exit 1
fi
echo "No failures."
