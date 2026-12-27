#pragma once
#ifndef _WIN32
#include <poll.h>
#endif

// No Scheme pointer survives a call. Both bounded wait paths release the
// Chez collector lock. Reads and writes use nonblocking sockets.
static bool tcp_retry(int error) {
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINTR;
#else
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
#endif
}

static intptr_t tcp_connect(const char *address, int port) {
    if (!ready) return -1;
    struct sockaddr_storage storage = {0};
    struct sockaddr_in *v4 = (struct sockaddr_in *)&storage;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&storage;
    Length length;
    if (inet_pton(AF_INET, address, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((unsigned short)port);
        length = sizeof(*v4);
    } else if (inet_pton(AF_INET6, address, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons((unsigned short)port);
        length = sizeof(*v6);
    } else return -2;

    Handle fd = socket(storage.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd == BAD) return -failure();
#ifdef _WIN32
    u_long mode = 1;
    int bad = ioctlsocket(fd, FIONBIO, &mode);
#else
    int bad = fcntl(fd, F_SETFL, O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (!bad) bad = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#endif
    if (bad || connect(fd, (struct sockaddr *)&storage, length) != 0) {
        int error = failure();
#ifdef _WIN32
        bool pending = error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
#else
        bool pending = error == EINPROGRESS || error == EINTR;
#endif
        if (bad || !pending) {
            release_socket(fd);
            return -error;
        }
    }
    return (intptr_t)fd;
}

// 0 = read, 1 = write, 2 = finish connect. A failed connect may look
// writable, so always read SO_ERROR before giving the socket to the caller.
static int tcp_wait(intptr_t handle, int mode, int ms) {
    Handle fd = (Handle)handle;
#ifdef _WIN32
    fd_set io, errors;
    FD_ZERO(&io);
    FD_SET(fd, &io);
    errors = io;
    struct timeval tv = {0, ms * 1000};
    int n = select(0, mode ? NULL : &io, mode ? &io : NULL, &errors, &tv);
#else
    struct pollfd p = {fd, (short)(mode ? POLLOUT : POLLIN), 0};
    int n = poll(&p, 1, ms);
#endif
    if (n < 0) {
        int error = failure();
        return tcp_retry(error) ? 0 : -error;
    }
    if (!n) return 0;
    if (mode == 2) {
        int error = 0;
        Length size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&error, &size)) return -failure();
        if (error) return -error;
    }
    return 1;
}

// A transient retry has its own value, distinct from EOF and OS errors.
static int tcp_result(int n) {
    if (n >= 0) return n;
    int error = failure();
    return tcp_retry(error) ? -1 : -1 - error;
}
static int tcp_read(intptr_t handle, unsigned char *data, int count) {
    return tcp_result((int)recv((Handle)handle, (char *)data, count, 0));
}
static int tcp_write(intptr_t handle, const unsigned char *data, int offset, int count) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    return tcp_result((int)send((Handle)handle, (const char *)data + offset, count, flags));
}
static void tcp_close(intptr_t handle) {
    release_socket((Handle)handle);
}

#include "moi_resolver.h"
static void dial_wait(const intptr_t *handles, int count, int ms) {
#ifdef _WIN32
    fd_set writes;
    FD_ZERO(&writes);
    for (int i = 0; i < count; ++i) FD_SET((Handle)handles[i], &writes);
    fd_set errors = writes;
    struct timeval tv = {0, ms * 1000};
    select(0, NULL, &writes, &errors, &tv);
#else
    struct pollfd fds[2 * PER_FAMILY];
    for (int i = 0; i < count; ++i) {
        fds[i].fd = (int)handles[i];
        fds[i].events = POLLOUT;
    }
    poll(fds, count, ms);
#endif
}
#include "moi_dial.h"
