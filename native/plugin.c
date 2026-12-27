// UDP and interface enumeration are app-thread operations. Each TCP socket
// belongs to exactly one worker and never uses the UDP slot table.
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
typedef SOCKET Handle;
typedef int Length;
#define BAD INVALID_SOCKET
#define failure() WSAGetLastError()
#define WOULD_BLOCK WSAEWOULDBLOCK
#define release_socket closesocket
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <unistd.h>
typedef int Handle;
typedef socklen_t Length;
#define BAD (-1)
#define failure() errno
#define WOULD_BLOCK EAGAIN
#define release_socket close
#endif
#include "moi_plugin.h"

enum { LIMIT = 32, MAX_DATA = 65507 };
typedef struct { Handle fd; int id; } Slot;
static Slot slots[LIMIT];
static unsigned serial;
static bool ready;
static Slot *lookup(int id) {
    for (int i = 0; id > 0 && i < LIMIT; ++i)
        if (slots[i].id == id) return &slots[i];
    return NULL;
}
static int close_udp(int id) {
    Slot *s = lookup(id);
    if (!s) return 0;
    release_socket(s->fd);
    s->id = 0;
    return 1;
}
static int open_udp(int port, int shared) {
    if (!ready) return -1;
    Slot *s = NULL;
    for (int i = 0; i < LIMIT; ++i)
        if (!slots[i].id) { s = &slots[i]; break; }
    if (!s || serial == 2147483647u) return -2;
    Handle fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == BAD) return -failure();
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_port = htons((unsigned short)port);
    int one = 1;
#ifdef _WIN32
    u_long nonblocking = 1;
    int bad = ioctlsocket(fd, FIONBIO, &nonblocking);
#else
    int bad = fcntl(fd, F_SETFL, O_NONBLOCK);
    if (!bad) bad = fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (bad || (shared && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one))) ||
        bind(fd, (struct sockaddr *)&local, sizeof(local))) {
        int error = failure();
        release_socket(fd);
        return -error;
    }
    s->fd = fd;
    return s->id = (int)++serial;
}
static int local_port(int id) {
    Slot *s = lookup(id);
    if (!s) return -1;
    struct sockaddr_in addr;
    Length n = sizeof(addr);
    return getsockname(s->fd, (struct sockaddr *)&addr, &n) ? -failure() : ntohs(addr.sin_port);
}
static int configure(int id, int action, const char *group) {
    Slot *s = lookup(id);
    if (!s) return -1;
    if (action < 2)
        return setsockopt(s->fd, SOL_SOCKET, SO_BROADCAST, (const char *)&action, sizeof(action)) ? -failure() : 1;
    struct ip_mreq membership = {0};
    if (inet_pton(AF_INET, group, &membership.imr_multiaddr) != 1 ||
        (ntohl(membership.imr_multiaddr.s_addr) >> 28) != 14) return -3;
    return setsockopt(s->fd, IPPROTO_IP, action == 2 ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP,
                      (const char *)&membership, sizeof(membership)) ? -failure() : 1;
}
static int send_udp(int id, const char *address, int port, const unsigned char *data, int count) {
    Slot *s = lookup(id);
    if (!s || count < 0 || count > MAX_DATA) return -1;
    struct sockaddr_in peer = {0};
    peer.sin_family = AF_INET;
    peer.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, address, &peer.sin_addr) != 1) return -3;
    int n = (int)sendto(s->fd, (const char *)data, count, 0, (struct sockaddr *)&peer, sizeof(peer));
    return n < 0 ? -failure() : n;
}
static int receive_udp(int id, unsigned char *data, unsigned char *peer) {
    Slot *s = lookup(id);
    if (!s) return -1;
    struct sockaddr_in address;
    Length size = sizeof(address);
    int n = (int)recvfrom(s->fd, (char *)data, MAX_DATA, 0, (struct sockaddr *)&address, &size);
    if (n < 0) {
        int error = failure();
        return error == WOULD_BLOCK ? 0 : -error;
    }
    SDL_memcpy(peer, &address.sin_addr, 4);
    SDL_memcpy(peer + 4, &address.sin_port, 2);
    return n + 1; // distinguish an empty datagram from an empty queue
}
static int interfaces(unsigned char *out) {
    int count = 0;
#ifdef _WIN32
    Handle fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == BAD) return -failure();
    INTERFACE_INFO info[128];
    DWORD size = 0;
    if (WSAIoctl(fd, SIO_GET_INTERFACE_LIST, NULL, 0, info, sizeof(info), &size, NULL, NULL)) {
        int error = failure();
        release_socket(fd);
        return -error;
    }
    release_socket(fd);
    for (unsigned i = 0; i < size / sizeof(info[0]); ++i) {
        if (!(info[i].iiFlags & IFF_UP)) continue;
        SDL_memcpy(out + count * 8, &info[i].iiAddress.AddressIn.sin_addr, 4);
        SDL_memcpy(out + count * 8 + 4, &info[i].iiNetmask.AddressIn.sin_addr, 4);
        ++count;
    }
#else
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list)) return -failure();
    for (struct ifaddrs *i = list; i && count < 128; i = i->ifa_next) {
        if (!(i->ifa_flags & IFF_UP) || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask) continue;
        SDL_memcpy(out + count * 8, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, 4);
        SDL_memcpy(out + count * 8 + 4, &((struct sockaddr_in *)i->ifa_netmask)->sin_addr, 4);
        ++count;
    }
    freeifaddrs(list);
#endif
    return count;
}
#if __has_include("moi_plain.h")
#include "moi_plain.h"
#endif
#if __has_include("moi_tls.h")
#include "moi_tls.h"
#endif
#if defined(MOI_NETWORK_PLAIN) || __has_include("moi_tls.h")
#include "moi_tcp_client.h"
#endif
static int stream_enabled(int mode) {
#ifdef MOI_NETWORK_PLAIN
    if (mode == 1) return 1;
#endif
#if __has_include("moi_tls.h")
    if (mode == 2) return tls_ready;
#endif
    (void)mode;
    return 0;
}
#if __has_include("moi_connection_cost.h")
#include "moi_connection_cost.h"
#endif

static void start(SDL_Window *window) {
    (void)window;
#ifdef _WIN32
    WSADATA data;
    ready = !WSAStartup(MAKEWORD(2, 2), &data);
#else
    ready = true;
#endif
#define BIND(name) moi_plugin_bind("moi_network_" #name, (void *)name)
    BIND(open_udp); BIND(close_udp); BIND(local_port); BIND(configure);
    BIND(send_udp); BIND(receive_udp); BIND(interfaces);
    BIND(stream_enabled);
#if __has_include("moi_tls.h")
    tls_ready = tls_load();
    if (tls_ready) {
        moi_plugin_bind("moi_network_tls_start", (void *)moi_tls_start);
        moi_plugin_bind("moi_network_tls_poll", (void *)moi_tls_poll);
        moi_plugin_bind("moi_network_tls_free", (void *)moi_tls_free);
        moi_plugin_bind("moi_network_tls_profile", (void *)moi_tls_profile);
        moi_plugin_bind("moi_network_tls_manage", (void *)moi_tls_manage);
        BIND(tls_transfer);
    }
#endif
#if defined(MOI_NETWORK_PLAIN) || __has_include("moi_tls.h")
    BIND(tcp_begin); BIND(tcp_advance); BIND(tcp_address); BIND(tcp_dial_error);
    BIND(tcp_take); BIND(tcp_dispose);
    BIND(tcp_wait); BIND(tcp_read); BIND(tcp_write); BIND(tcp_close);
#endif
#if __has_include("moi_connection_cost.h")
    BIND(query_cost);
#endif
#undef BIND
}
static void shutdown_udp(void) {
#if __has_include("moi_tls.h")
    if (tls_ready) moi_tls_manage(0, 3);
    tls_ready = false;
#endif
    for (int i = 0; i < LIMIT; ++i) if (slots[i].id) close_udp(slots[i].id);
#ifdef _WIN32
    if (ready) WSACleanup();
#endif
    ready = false;
}
const MoiPluginV2 moi_moi_network_plugin = { .init = start, .close = shutdown_udp };
