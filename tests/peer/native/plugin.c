// Private release fixture, excluded from the package ZIP. Bind only the
// loopback adapter on an ephemeral port. One connection per test.
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Socket;
typedef int Length;
#define drop closesocket
#define BAD INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <sys/select.h>
#include <unistd.h>
typedef int Socket;
typedef socklen_t Length;
#define drop close
#define BAD (-1)
#endif
#include "moi_plugin.h"

static Socket listener;
static SDL_Thread *thread;
static SDL_AtomicInt stopping;
static int expected;

static bool readable(Socket fd) {
#ifndef _WIN32
    if (fd >= FD_SETSIZE) return false;
#endif
    Uint64 end = SDL_GetTicks() + 4000;
    while (!SDL_GetAtomicInt(&stopping) && SDL_GetTicks() < end) {
        struct timeval tv = {0, 10000};
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(fd, &fds);
        int n = select((int)fd + 1, &fds, NULL, NULL, &tv);
        if (n) return n > 0;
    }
    return false;
}
static int SDLCALL serve(void *unused) {
    (void)unused;
    if (!readable(listener)) return -1;
    Socket fd = accept(listener, NULL, NULL);
    if (fd == BAD) return -2;
    int count = 0;
    if (expected == -2) {
        // A non-TLS peer must never get a plaintext retry or application callback.
        char hello[4096];
        if (readable(fd) && recv(fd, hello, sizeof(hello), 0) > 0) {
            const char reply[] = "HTTP/1.0 200 OK\r\n\r\n";
            send(fd, reply, sizeof(reply) - 1, 0);
        }
    } else if (expected < 0) {
        // Do not drain input. Backpressure must expire at the client's deadline.
        Uint64 end = SDL_GetTicks() + 4000;
        while (!SDL_GetAtomicInt(&stopping) && SDL_GetTicks() < end) SDL_Delay(1);
    } else {
        unsigned char bytes[16384];
        while (count < expected && readable(fd)) {
            int n = (int)recv(fd, (char *)bytes, sizeof(bytes), 0);
            if (n <= 0) break;
            for (int i = 0; i < n; ++i) {
                if (bytes[i] != (unsigned char)(count + i)) { drop(fd); return -3; }
            }
            count += n;
        }
        if (count == expected && expected > 0) {
            int flags = 0;
#ifdef MSG_NOSIGNAL
            flags = MSG_NOSIGNAL;
#endif
#ifdef SO_NOSIGPIPE
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            if (send(fd, "ACK", 3, flags) != 3) count = -4;
        }
    }
    drop(fd);
    return count;
}
static int finish(void) {
    int result = -1;
    if (thread) {
        SDL_SetAtomicInt(&stopping, 1);
        SDL_WaitThread(thread, &result);
        drop(listener);
        thread = NULL;
    }
    return result;
}
static int start(int bytes, int ipv6) {
    if (thread) return 0;
    expected = bytes;
    SDL_SetAtomicInt(&stopping, 0);
    int family = ipv6 ? AF_INET6 : AF_INET;
    listener = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (listener == BAD) return 0;
    struct sockaddr_storage storage = {0};
    struct sockaddr_in *v4 = (struct sockaddr_in *)&storage;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&storage;
    Length length = ipv6 ? sizeof(*v6) : sizeof(*v4);
    if (ipv6) {
        v6->sin6_family = AF_INET6;
        inet_pton(AF_INET6, "::1", &v6->sin6_addr);
    } else {
        v4->sin_family = AF_INET;
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (bytes < 0) {
        int small = 4096;
        setsockopt(listener, SOL_SOCKET, SO_RCVBUF, (const char *)&small, sizeof(small));
    }
    if (bind(listener, (struct sockaddr *)&storage, length) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&storage, &length)) {
        drop(listener);
        return 0;
    }
    thread = SDL_CreateThread(serve, "loopback-peer", NULL);
    if (!thread) { drop(listener); return 0; }
    return ntohs(ipv6 ? v6->sin6_port : v4->sin_port);
}
static void init(SDL_Window *window) {
    (void)window;
    moi_plugin_bind("test_peer_start", (void *)start);
    moi_plugin_bind("test_peer_finish", (void *)finish);
}
static void stop(void) { finish(); }
const MoiPluginV2 moi_test_peer_plugin = { .init = init, .close = stop };
