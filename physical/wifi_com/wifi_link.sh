#!/bin/bash

# ==============================================================================
# Brings a direct Wi-Fi link between two hosts up or down on a Wi-Fi interface
# set aside for it (WIFI_IFACE, e.g. a USB dongle), leaving the interface that
# carries the host's own connection alone:
#
#   ./wifi_link.sh ap  [MINUTES]   # opens an AP with the provisioned SSID on
#                                  # WIFI_IFACE, 192.168.77.1
#   ./wifi_link.sh sta [MINUTES]   # joins that AP on WIFI_IFACE,
#                                  # 192.168.77.2
#   ./wifi_link.sh down            # takes the link down and hands the
#                                  # interface back to NetworkManager
#
# The interface is its own radio, so the channel is fixed (WIFI_CHANNEL,
# default 36) instead of following the host's other connections. The link
# uses fixed addresses (192.168.77.1 for the AP, 192.168.77.2 for the station)
# and gets no gateway, so no other traffic is routed over it. wlan0 is
# refused, since it usually carries the host's own connection. Every "up"
# first arms a systemd timer that runs "down" after MINUTES (default 15), so
# a link that misbehaves is removed even if this host becomes unreachable.
#
# The AP uses the system's regulatory domain as is: setting country_code in
# hostapd.conf when the domain already matches makes hostapd wait forever in
# COUNTRY_UPDATE for a change event that never comes (beacons go out, but no
# station can authenticate).
#
# Requires sudo; "ap" requires hostapd (apt-get install hostapd).
# Environment: WIFI_IFACE (default wlan1), WIFI_CHANNEL (default 36),
# WIFI_CREDS_FILE (the SSID and passphrase; required for ap and sta).
# ==============================================================================

set -e

ROLE="$1"
MINUTES="${2:-15}"
IFACE="${WIFI_IFACE:-wlan1}"
CHANNEL="${WIFI_CHANNEL:-36}"
# The SSID and passphrase are never hardcoded: Auth provisions a fresh pair per
# authorized execution, and the caller passes them through WIFI_CREDS_FILE, the
# lines SSID=... and PASSPHRASE=... in a file or a pipe (wifi_measure_link_up
# uses /dev/fd/3). load_creds() requires them for the ap/sta roles.
SSID=""
PASSPHRASE=""
# The link's fixed point-to-point addresses.
AP_ADDR="192.168.77.1/24"
STA_ADDR="192.168.77.2/24"
RUN_DIR="/run/iotauth-wifi-link"
REVERT_UNIT="iotauth-wifi-link-revert"
SCRIPT="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
IW=/usr/sbin/iw

# Loads SSID/PASSPHRASE from WIFI_CREDS_FILE; required for ap/sta. No hardcoded
# fallback, so a misconfigured run fails instead of using stale credentials.
load_creds() {
    if [ -z "${WIFI_CREDS_FILE:-}" ] || [ ! -r "$WIFI_CREDS_FILE" ]; then
        echo "No readable WIFI_CREDS_FILE: an Auth-provisioned SSID/password is required." >&2
        exit 1
    fi
    # Parsed, not sourced, so its content never runs as code. A pipe can be
    # read only once, which this loop does.
    local key value
    while IFS='=' read -r key value; do
        case "$key" in
        SSID) SSID="$value" ;;
        PASSPHRASE) PASSPHRASE="$value" ;;
        esac
    done < "$WIFI_CREDS_FILE"
    if [ -z "${SSID:-}" ] || [ -z "${PASSPHRASE:-}" ]; then
        echo "WIFI_CREDS_FILE is missing SSID or PASSPHRASE." >&2
        exit 1
    fi
}

# Stops the hostapd/wpa_supplicant of an earlier "up" and removes RUN_DIR.
# RUN_DIR is root-only (0700), so its pid files are listed and read as root;
# as the calling user the glob would match nothing. Each daemon gets up to
# 5 s to exit, so a following "up" does not race its shutdown.
stop_daemons() {
    sudo sh -c 'for f in "$1"/*.pid; do
        [ -f "$f" ] || continue
        pid=$(cat "$f")
        kill "$pid" 2>/dev/null || continue
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
    done; true' sh "$RUN_DIR" || true
    sudo rm -rf "$RUN_DIR"
}

down() {
    stop_daemons
    if $IW dev "$IFACE" info > /dev/null 2>&1; then
        sudo ip addr flush dev "$IFACE"
        sudo nmcli dev set "$IFACE" managed yes 2>/dev/null || true
    fi
    sudo systemctl stop "$REVERT_UNIT.timer" 2>/dev/null || true
    echo "Wi-Fi link removed."
}

# Takes the interface from NetworkManager and arms the revert.
prepare() {
    if [ "$IFACE" = wlan0 ]; then
        echo "Refusing to use wlan0: it usually carries this host's own connection."
        exit 1
    fi
    if ! $IW dev "$IFACE" info > /dev/null 2>&1; then
        echo "No $IFACE: is the Wi-Fi dongle plugged in?"
        exit 1
    fi
    # The link of an earlier run stays up until its timer fires; a second
    # hostapd or wpa_supplicant on the same interface would fail.
    stop_daemons
    sudo systemctl stop "$REVERT_UNIT.timer" 2>/dev/null || true
    sudo systemctl reset-failed "$REVERT_UNIT.service" "$REVERT_UNIT.timer" 2>/dev/null || true
    sudo systemd-run --quiet --unit="$REVERT_UNIT" --on-active="${MINUTES}m" \
        --setenv=WIFI_IFACE="$IFACE" /bin/bash "$SCRIPT" down
    echo "Armed: the link is removed in $MINUTES min ($REVERT_UNIT.timer)."
    sudo nmcli dev set "$IFACE" managed no
    sudo ip addr flush dev "$IFACE"
    sudo ip link set "$IFACE" up
    sudo mkdir -p "$RUN_DIR"
    sudo chmod 700 "$RUN_DIR"  # hostapd.conf/wpa.conf hold the passphrase
}

case "$ROLE" in
down)
    down
    ;;
ap)
    load_creds
    prepare
    if [ "$CHANNEL" -le 14 ]; then HW_MODE=g; else HW_MODE=a; fi
    sudo tee "$RUN_DIR/hostapd.conf" > /dev/null <<EOF
interface=$IFACE
driver=nl80211
ssid=$SSID
hw_mode=$HW_MODE
channel=$CHANNEL
ieee80211n=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=$PASSPHRASE
EOF
    echo "Starting AP $SSID on $IFACE, channel $CHANNEL..."
    sudo hostapd -B -P "$RUN_DIR/hostapd.pid" -f "$RUN_DIR/hostapd.log" \
        "$RUN_DIR/hostapd.conf" || { sudo cat "$RUN_DIR/hostapd.log"; exit 1; }
    sudo ip addr add "$AP_ADDR" dev "$IFACE"
    echo "AP up: $IFACE ${AP_ADDR%/*}"
    ;;
sta)
    load_creds
    prepare
    sudo tee "$RUN_DIR/wpa.conf" > /dev/null <<EOF
ctrl_interface=$RUN_DIR/wpa_ctrl
p2p_disabled=1
network={
    ssid="$SSID"
    psk="$PASSPHRASE"
    key_mgmt=WPA-PSK
}
EOF
    sudo wpa_supplicant -B -i "$IFACE" -c "$RUN_DIR/wpa.conf" \
        -P "$RUN_DIR/wpa_supplicant.pid" -f "$RUN_DIR/wpa_supplicant.log"
    for _ in $(seq 1 20); do
        $IW dev "$IFACE" link | grep -q "^Connected" && break
        sleep 1
    done
    if ! $IW dev "$IFACE" link | grep -q "^Connected"; then
        echo "$IFACE did not associate with $SSID:"
        sudo tail -20 "$RUN_DIR/wpa_supplicant.log"
        exit 1
    fi
    sudo ip addr add "$STA_ADDR" dev "$IFACE"
    echo "Station up: $IFACE ${STA_ADDR%/*}"
    $IW dev "$IFACE" link | grep -E "Connected|freq|signal"
    ;;
*)
    echo "Usage: $0 ap [MINUTES] | sta [MINUTES] | down"
    exit 1
    ;;
esac
