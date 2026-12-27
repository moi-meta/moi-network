// Run the actual dial state machine with a virtual clock. No live DNS,
// unreachable IP ranges, or assumptions about how quickly connect fails.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

typedef uint32_t Uint32;
enum { PER_FAMILY = 8 };
typedef struct {
    char addresses[PER_FAMILY][INET6_ADDRSTRLEN];
    int count, error;
    uint64_t ready;
} Lookup;
static Lookup answers[2];
static int calls, drops, closes, launches, failure, winner, busy;
static uint64_t now, when[16];
static char order[16][INET6_ADDRSTRLEN];
static uint64_t SDL_GetTicks(void) { return now; }
static void SDL_Delay(Uint32 ms) { now += ms; }
static Lookup *lookup_start(const char *host, int family) {
    assert(!strcmp(host, "peer.test"));
    ++calls;
    return busy == calls ? NULL : &answers[family == AF_INET];
}
static bool lookup_done(Lookup *q) { return now >= q->ready; }
static void lookup_drop(Lookup *q) { if (q) ++drops; }
static intptr_t tcp_connect(const char *ip, int port) {
    assert(port == 9000 && launches < 16);
    when[launches] = now;
    memcpy(order[launches], ip, strlen(ip) + 1);
    ++launches;
    return failure == -launches ? -51 : launches;
}
static void tcp_close(intptr_t fd) {
    int bit = 1 << (int)fd;
    assert(!(closes & bit));
    closes |= bit;
}
static int tcp_wait(intptr_t fd, int mode, int ms) {
    assert(mode == 2 && !ms);
    return fd == failure ? -52 : fd == winner;
}
static void dial_wait(const intptr_t *fds, int count, int ms) {
    assert(fds && count && ms > 0 && ms <= 20);
    now += ms;
}
#include "../native/moi_dial.h"

static Dial *setup(int port) {
    calls = drops = closes = launches = failure = winner = busy = 0;
    now = 100;
    answers[0] = (Lookup){{"::1", "::2"}, 2, 0, 100};
    answers[1] = (Lookup){{"127.0.0.1", "127.0.0.2"}, 2, 0, 100};
    return tcp_begin("peer.test", 0, port);
}
static void run(Dial *d, int expected) {
    int status;
    do {
        assert(now < 2000);
        status = tcp_advance(d, 10);
    } while (status == DIAL_PENDING);
    assert(status == expected);
}
int main(void) {
    Dial *d = setup(0);
    answers[1].count = 1;
    run(d, DIAL_OK);
    assert(calls == 2 && drops == 2 && !launches);
    assert(!strcmp(tcp_address(d, 0), "::1") && !strcmp(tcp_address(d, 1), "127.0.0.1"));
    assert(!strcmp(tcp_address(d, 2), "::2") && !tcp_address(d, 3));
    tcp_dispose(d);

    d = setup(9000);
    winner = 4;
    run(d, DIAL_OK);
    assert(launches == 4 && !strcmp(order[0], "::1") && !strcmp(order[1], "127.0.0.1"));
    assert(!strcmp(order[2], "::2") && !strcmp(order[3], "127.0.0.2"));
    for (int i = 1; i < 4; ++i) assert(when[i] - when[i - 1] == 250);
    assert(tcp_take(d) == 4);
    tcp_dispose(d);
    assert(closes == 14 && drops == 2); // losers only

    d = setup(9000);
    answers[0].ready = 5000;
    winner = 1;
    run(d, DIAL_OK);
    assert(when[0] == 150 && !strcmp(order[0], "127.0.0.1"));
    tcp_dispose(d); // cancellation just before handoff also owns the winner
    assert(closes == 2 && drops == 2);

    d = setup(9000);
    answers[0].ready = 120;
    winner = 1;
    run(d, DIAL_OK);
    assert(when[0] == 120 && !strcmp(order[0], "::1"));
    tcp_dispose(d);

    d = setup(9000);
    answers[0].ready = 180; // IPv6 arrives after IPv4 has started
    winner = 2;
    run(d, DIAL_OK);
    assert(!strcmp(order[0], "127.0.0.1") && !strcmp(order[1], "::1"));
    tcp_dispose(d);

    for (int i = -1; i <= 1; i += 2) {
        d = setup(9000);
        failure = i;
        winner = 2;
        run(d, DIAL_OK);
        assert(launches == 2 && when[1] - when[0] == 10);
        tcp_dispose(d);
        assert(closes == (i == 1 ? 6 : 4));
    }
    d = setup(9000);
    answers[1].ready = 9999;
    assert(tcp_advance(d, 10) == DIAL_PENDING);
    tcp_dispose(d); // session timeout with both a pending socket and lookup
    assert(closes == 2 && drops == 2);

    d = setup(9000);
    answers[0].count = answers[1].count = 0;
    answers[0].error = 44;
    run(d, DIAL_LOOKUP);
    assert(tcp_dial_error(d) == 44 && !launches);
    tcp_dispose(d);

    calls = drops = 0;
    busy = 2;
    d = tcp_begin("peer.test", 0, 9000);
    run(d, DIAL_BUSY);
    tcp_dispose(d);
    assert(drops == 1);
    puts("PASS resolution grace, stagger, failure, late answers and contender ownership");
    return 0;
}
