#ifndef SST_PHYSICAL_WIFI_RSSI_DEVICE_H
#define SST_PHYSICAL_WIFI_RSSI_DEVICE_H

#include <stddef.h>
#include <stdint.h>

/* The radio side of the WIFI_RSSI PROXIMITY check: a direct Wi-Fi link on
 * a USB dongle (wifi_link.sh), whose one peer -- the station on the AP, or
 * the AP on the station -- is the authenticated SST peer. Depends on nothing
 * but libc (portable unit test: tests/wifi_rssi_test.c). */

/* What the driver last recorded about the one peer on the link. */
typedef struct {
    int8_t signal_dbm;   /* RSSI of the last frame received from the peer */
    uint64_t rx_packets; /* frames received from the peer so far */
} wifi_station_info;

/* Parses `iw dev IFACE station dump` output, which must list exactly one
 * station, with its "signal:" (not "signal avg:") and "rx packets:".
 * @return 0, or -1. */
int wifi_station_parse(const char* dump, wifi_station_info* out);

/* Runs and parses `iw dev IFACE station dump`. Refuses when the interface
 * lists no or several peers, so it never measures the wrong device.
 * @return 0, or -1. */
int wifi_station_read(const char* iface, wifi_station_info* out);

/* Sends one ICMP echo request to `peer_ip` out of `iface` (ping -c 1 -W 1),
 * so the peer answers with a frame. @return 0 when a reply came, else -1. */
int wifi_probe_peer(const char* iface, const char* peer_ip);

/* The name of the interface that holds `sock`'s local IPv4 address. That is
 * not necessarily the link the traffic uses: under Linux's weak host model a
 * packet for a local address is accepted on any interface. The measurement
 * sockets below are therefore also bound to their interface. @return 0, or
 * -1. */
int wifi_rssi_socket_iface(int sock, char* iface, size_t capacity);

/* The IPv4 address of `sock`'s peer, as text. @return 0, or -1. */
int wifi_rssi_socket_peer(int sock, char* ip, size_t capacity);

/* The measurement Wi-Fi link: a socket on the dongle link (wifi_link.sh),
 * separate from the SST handshake transport. The locker is the AP and
 * listens, the robot is the station and connects; getpeername() on the result
 * gives each side the other's address on the measured link. */

/* The local IPv4 address of `iface`, as text. @return 0, or -1. */
int wifi_iface_ipv4(const char* iface, char* out, size_t n);

/* Brings the dongle link up on `iface` by running `script ap|sta <minutes>`
 * with WIFI_IFACE=`iface` (the script runs each privileged step with sudo, so
 * the caller needs root or passwordless sudo). `ssid` (1-32 characters) and
 * `passphrase` (8-63) must be plain tokens of [A-Za-z0-9_-]. They are passed
 * to the script on a pipe, as the lines SSID=... and PASSPHRASE=... read from
 * WIFI_CREDS_FILE=/dev/fd/3, so they appear neither in the process table nor
 * in a file. @return 0, or -1. */
int wifi_measure_link_up(const char* script, const char* iface, int is_ap,
                         int minutes, const char* ssid, const char* passphrase);

/* Locker: bind a listener to `iface` (SO_BINDTODEVICE, where available), its
 * IPv4 address and `port`. @return 0 and *listen_fd, or -1. */
int wifi_measure_listen(const char* iface, int port, int* listen_fd);

/* Locker: accept one measurement connection, waiting at most `timeout_ms`;
 * `peer_ip` receives the station's address on the measured link. @return the
 * connected fd, or -1. */
int wifi_measure_accept(int listen_fd, unsigned timeout_ms, char* peer_ip,
                        size_t n);

/* Robot: connect to `host`:`port` from `iface` (SO_BINDTODEVICE, where
 * available), retrying up to `retries` times while the link associates;
 * `peer_ip` receives the AP's address on the measured link. @return the
 * connected fd, or -1. */
int wifi_measure_connect(const char* iface, const char* host, int port,
                         int retries, char* peer_ip, size_t n);

/* Samples whose RSSI is known to come from a frame received after a point
 * in time. wifi_fresh_begin() records the peer's frame counter; each sample
 * then probes the peer and accepts the driver's RSSI only once the counter
 * has grown past the last value seen, i.e. a new frame arrived since: the
 * counter and the RSSI are updated together for every received frame
 * (mac80211). The RSSI is read after the counter showed growth, so it is
 * that new frame's or a later one's. A cached value of an older frame is
 * never accepted. The radio is passed in for tests. */
#define WIFI_FRESH_TRIES 3
typedef struct {
    void* ctx;
    int (*read)(void* ctx, wifi_station_info* out);
    int (*probe)(void* ctx); /* asks the peer for a frame; result unused */
    uint64_t last_rx_packets;
    unsigned probes; /* sent so far, for the record */
} wifi_fresh_sampler;

/* Reads the current frame counter. Every later sample is from a frame
 * received after this call started. @return 0, or -1. */
int wifi_fresh_begin(wifi_fresh_sampler* s);
/* One RSSI from a frame newer than any previous sample's (up to
 * WIFI_FRESH_TRIES probes). @return 0, or -1 when no new frame came. */
int wifi_fresh_sample(wifi_fresh_sampler* s, int8_t* rssi);

#endif  // SST_PHYSICAL_WIFI_RSSI_DEVICE_H
