#include "wifi_rssi_device.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int valid_iface(const char* iface) {
    /* iface goes into a command line: interface names only. */
    return iface && *iface && strlen(iface) < IFNAMSIZ &&
           strspn(iface, "abcdefghijklmnopqrstuvwxyz0123456789_-") ==
               strlen(iface);
}

/* The SSID and passphrase end up in hostapd/wpa_supplicant configuration
 * files: plain tokens of a valid length only (Auth generates both from
 * [A-Za-z0-9]). */
static int valid_token(const char* s, size_t min, size_t max) {
    if (!s) return 0;
    size_t n = strlen(s);
    return n >= min && n <= max &&
           strspn(s,
                  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "0123456789_-") == n;
}

/* Clears a secret; volatile, so the stores are not optimized away. */
static void wipe(char* p, size_t n) {
    volatile char* v = p;
    while (n--) *v++ = 0;
}

int wifi_station_parse(const char* dump, wifi_station_info* out) {
    int stations = 0, have_signal = 0, have_rx = 0, signal = 0;
    unsigned long long rx = 0;
    for (const char* line = dump; line && *line;) {
        if (!strncmp(line, "Station ", 8)) ++stations;
        /* "\tsignal:  \t-17 [-17] dBm"; not "signal avg:". */
        if (!strncmp(line, "\tsignal:", 8))
            have_signal = sscanf(line + 8, " %d", &signal) == 1;
        if (!strncmp(line, "\trx packets:", 12))
            have_rx = sscanf(line + 12, " %llu", &rx) == 1;
        line = strchr(line, '\n');
        if (line) ++line;
    }
    if (stations != 1 || !have_signal || !have_rx || signal < -127 ||
        signal > 20)
        return -1;
    out->signal_dbm = (int8_t)signal;
    out->rx_packets = rx;
    return 0;
}

int wifi_station_read(const char* iface, wifi_station_info* out) {
    if (!valid_iface(iface)) return -1;
    char cmd[64], dump[16384];
    snprintf(cmd, sizeof(cmd), "/usr/sbin/iw dev %s station dump", iface);
    FILE* f = popen(cmd, "r");
    if (!f) {
        perror("Wi-Fi RSSI: iw");
        return -1;
    }
    size_t n = fread(dump, 1, sizeof(dump) - 1, f);
    int full = n == sizeof(dump) - 1;
    dump[n] = 0;
    if (pclose(f) != 0 || full || wifi_station_parse(dump, out)) {
        fprintf(stderr,
                "ERROR: Wi-Fi RSSI: no single peer with a signal on %s.\n",
                iface);
        return -1;
    }
    return 0;
}

int wifi_probe_peer(const char* iface, const char* peer_ip) {
    struct in_addr a;
    if (!valid_iface(iface) || !peer_ip || inet_pton(AF_INET, peer_ip, &a) != 1)
        return -1;
    /* No shell: ping's output is not needed, only that it ran. */
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) {
            dup2(null, STDOUT_FILENO);
            dup2(null, STDERR_FILENO);
        }
        execl("/usr/bin/ping", "ping", "-n", "-q", "-c", "1", "-W", "1", "-I",
              iface, peer_ip, (char*)NULL);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int wifi_fresh_begin(wifi_fresh_sampler* s) {
    wifi_station_info info;
    if (!s || !s->read || !s->probe || s->read(s->ctx, &info)) return -1;
    s->last_rx_packets = info.rx_packets;
    return 0;
}

int wifi_fresh_sample(wifi_fresh_sampler* s, int8_t* rssi) {
    for (int i = 0; i < WIFI_FRESH_TRIES; ++i) {
        wifi_station_info seen, now;
        s->probe(s->ctx);
        s->probes++;
        if (s->read(s->ctx, &seen)) return -1;
        if (seen.rx_packets <= s->last_rx_packets) continue;
        /* A new frame was counted. Its RSSI was recorded along with the
         * count, so this second read returns that frame's or a newer one's. */
        if (s->read(s->ctx, &now) || now.rx_packets < seen.rx_packets)
            return -1;
        *rssi = now.signal_dbm;
        s->last_rx_packets = now.rx_packets;
        return 0;
    }
    fprintf(stderr, "ERROR: Wi-Fi RSSI: no new frame from the peer.\n");
    return -1;
}

int wifi_rssi_socket_iface(int sock, char* iface, size_t capacity) {
    struct sockaddr_in local = {0};
    socklen_t len = sizeof(local);
    if (getsockname(sock, (struct sockaddr*)&local, &len) ||
        local.sin_family != AF_INET)
        return -1;
    struct ifaddrs* list;
    if (getifaddrs(&list)) return -1;
    int rc = -1;
    for (struct ifaddrs* a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        const struct sockaddr_in* in = (const struct sockaddr_in*)a->ifa_addr;
        if (in->sin_addr.s_addr == local.sin_addr.s_addr &&
            strlen(a->ifa_name) < capacity) {
            strcpy(iface, a->ifa_name);
            rc = 0;
            break;
        }
    }
    freeifaddrs(list);
    return rc;
}

int wifi_rssi_socket_peer(int sock, char* ip, size_t capacity) {
    struct sockaddr_in peer = {0};
    socklen_t len = sizeof(peer);
    if (getpeername(sock, (struct sockaddr*)&peer, &len) ||
        peer.sin_family != AF_INET ||
        !inet_ntop(AF_INET, &peer.sin_addr, ip, (socklen_t)capacity))
        return -1;
    return 0;
}

/* ---- Measurement Wi-Fi link: a socket on the dongle link (wifi_link.sh),
 * kept separate from the SST handshake transport. The locker is the AP and
 * listens; the robot is the station and connects. getpeername() on the
 * resulting socket gives each side the other's address on the measured link,
 * replacing any dependency on the handshake socket's peer. ---- */

int wifi_iface_ipv4(const char* iface, char* out, size_t n) {
    if (!valid_iface(iface)) return -1;
    struct ifaddrs* list;
    if (getifaddrs(&list)) return -1;
    int rc = -1;
    for (struct ifaddrs* a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(a->ifa_name, iface)) continue;
        const struct sockaddr_in* in = (const struct sockaddr_in*)a->ifa_addr;
        if (inet_ntop(AF_INET, &in->sin_addr, out, (socklen_t)n)) rc = 0;
        break;
    }
    freeifaddrs(list);
    return rc;
}

int wifi_measure_link_up(const char* script, const char* iface, int is_ap,
                         int minutes, const char* ssid,
                         const char* passphrase) {
    if (!script || !*script || !valid_iface(iface) ||
        !valid_token(ssid, 1, 32) || !valid_token(passphrase, 8, 63))
        return -1;
    char mins[16], creds[128];
    snprintf(mins, sizeof(mins), "%d", minutes);
    /* The SSID/passphrase reach the script on a pipe (fd 3), never the command
     * line or a file, so they appear neither in the process table nor on
     * disk. The two lines fit in the pipe's buffer, so they are written and
     * the write end closed before the script starts: it reads them up to EOF,
     * and an early exit cannot leave this side writing to a closed pipe. */
    int len = snprintf(creds, sizeof(creds), "SSID=%s\nPASSPHRASE=%s\n", ssid,
                       passphrase);
    int fds[2], rc = -1;
    if (pipe(fds)) goto out;
    int wrote = write(fds[1], creds, (size_t)len) == len;
    close(fds[1]);
    pid_t pid = wrote ? fork() : -1;
    if (pid < 0) {
        close(fds[0]);
        goto out;
    }
    if (pid == 0) {
        if (fds[0] != 3) {
            if (dup2(fds[0], 3) < 0) _exit(127);
            close(fds[0]);
        }
        /* The script brings up the interface named by WIFI_IFACE: the one
         * this side then listens or connects and samples on. */
        setenv("WIFI_IFACE", iface, 1);
        setenv("WIFI_CREDS_FILE", "/dev/fd/3", 1);
        execl(script, script, is_ap ? "ap" : "sta", mins, (char*)NULL);
        _exit(127);
    }
    close(fds[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0)
        rc = 0;
out:
    wipe(creds, sizeof(creds));
    return rc;
}

/* Ties `fd` to `iface` (SO_BINDTODEVICE; before Linux 5.7 it needs
 * CAP_NET_RAW). Binding to the interface's address is not enough: under
 * Linux's weak host model a packet for a local address is accepted on any
 * interface, so a peer reaching that address over another link would bypass
 * the measured one. @return 0, or -1. */
static int bind_to_iface(int fd, const char* iface) {
#ifdef SO_BINDTODEVICE
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface,
                      (socklen_t)strlen(iface) + 1);
#else
    (void)fd;
    (void)iface;
    return 0;
#endif
}

/* Locker side: bind a listener to `iface` and its IPv4 address, and port. The
 * interface must already be up (wifi_measure_link_up). @return 0 and
 * *listen_fd, or -1. */
int wifi_measure_listen(const char* iface, int port, int* listen_fd) {
    char ip[INET_ADDRSTRLEN];
    /* The AP address appears a moment after the link comes up. */
    int have_ip = -1;
    for (int t = 0; t < 50 && have_ip; ++t) {
        have_ip = wifi_iface_ipv4(iface, ip, sizeof(ip));
        if (have_ip) usleep(100000);
    }
    if (have_ip) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (bind_to_iface(fd, iface) ||
        inet_pton(AF_INET, ip, &addr.sin_addr) != 1 ||
        bind(fd, (struct sockaddr*)&addr, sizeof(addr)) || listen(fd, 1)) {
        close(fd);
        return -1;
    }
    *listen_fd = fd;
    return 0;
}

/* Locker side: accept one measurement connection within `timeout_ms`, so a
 * robot that never connects cannot block the locker; report the peer's
 * address on the measured link. @return the connected fd, or -1. */
int wifi_measure_accept(int listen_fd, unsigned timeout_ms, char* peer_ip,
                        size_t n) {
    struct pollfd p = {.fd = listen_fd, .events = POLLIN};
    if (poll(&p, 1, (int)timeout_ms) != 1) return -1;
    int fd = accept(listen_fd, NULL, NULL);
    if (fd < 0) return -1;
    /* The timing exchange sends one small frame at a time and waits for the
     * reply, so disable Nagle: otherwise a direction switch hits a ~40 ms
     * delayed-ACK/Nagle stall that dominates one round's response time. */
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (wifi_rssi_socket_peer(fd, peer_ip, n)) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Robot side: connect from `iface` to the locker's measured-link address,
 * retrying while the link associates. Reports the peer's address on the
 * measured link. @return the connected fd, or -1. */
int wifi_measure_connect(const char* iface, const char* host, int port,
                         int retries, char* peer_ip, size_t n) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (!valid_iface(iface) || inet_pton(AF_INET, host, &addr.sin_addr) != 1)
        return -1;
    for (int t = 0; t <= retries; ++t) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (bind_to_iface(fd, iface)) {
            close(fd);
            return -1;
        }
        if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
            int one = 1; /* disable Nagle; see wifi_measure_accept */
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            if (wifi_rssi_socket_peer(fd, peer_ip, n)) {
                close(fd);
                return -1;
            }
            return fd;
        }
        close(fd);
        if (t < retries) usleep(200000);
    }
    return -1;
}
