#pragma once
// The worker owns this state. Family 0 prefers IPv6, family 1 is IPv4.
// A single resolver request per family supplies its stable OS address order.
enum { DIAL_PENDING, DIAL_OK, DIAL_LOOKUP, DIAL_SOCKET, DIAL_BUSY };
enum { RESOLUTION_DELAY = 50, ATTEMPT_DELAY = 250, FAILURE_DELAY = 10 };
typedef struct {
    Lookup *queries[2];
    char addresses[2][PER_FAMILY][INET6_ADDRSTRLEN];
    int count[2], used[2], prefer, port, error, status;
    intptr_t active[2 * PER_FAMILY], winner;
    int live;
    uint64_t grace, next, minimum;
} Dial;

static void tcp_dispose(Dial *d) {
    for (int i = 0; i < d->live; ++i) tcp_close(d->active[i]);
    if (d->winner >= 0) tcp_close(d->winner);
    for (int i = 0; i < 2; ++i) lookup_drop(d->queries[i]);
    free(d);
}
static Dial *tcp_begin(const char *host, int family, int port) {
    if (!host || !*host || strlen(host) > 254) return NULL;
    Dial *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->winner = -1;
    d->port = port; // zero means resolve without connecting
    unsigned char binary[16];
    int literal = inet_pton(AF_INET6, host, binary) == 1 ? 6 :
                  inet_pton(AF_INET, host, binary) == 1 ? 4 : 0;
    if (literal) {
        if ((family && family != literal) || strlen(host) >= INET6_ADDRSTRLEN) {
            d->status = DIAL_LOOKUP;
        } else {
            int side = literal == 4;
            memcpy(d->addresses[side][0], host, strlen(host) + 1);
            d->count[side] = 1;
        }
    } else if (strchr(host, ':') || strspn(host, ".0123456789") == strlen(host)) {
        // Malformed literals must never fall through to name search.
        d->status = DIAL_LOOKUP;
    } else {
        for (int i = 0; i < 2; ++i) {
            if (family && family != (i ? 4 : 6)) continue;
            d->queries[i] = lookup_start(host, i ? AF_INET : AF_INET6);
            if (!d->queries[i]) {
                d->status = DIAL_BUSY;
                break;
            }
        }
    }
    return d;
}
static void dial_answers(Dial *d, uint64_t now) {
    for (int i = 0; i < 2; ++i) {
        Lookup *q = d->queries[i];
        if (!q || !lookup_done(q)) continue;
        if (q->count) {
            memcpy(d->addresses[i], q->addresses, sizeof(q->addresses));
            d->count[i] = q->count;
            if (i == 1 && d->queries[0]) d->grace = now + RESOLUTION_DELAY;
        } else if (!d->error) d->error = q->error;
        d->queries[i] = NULL;
        lookup_drop(q);
    }
}
// Return numeric addresses in the same alternating order as a fresh dial.
static const char *tcp_address(Dial *d, int index) {
    int pair = d->count[0] < d->count[1] ? d->count[0] : d->count[1];
    if (index < 0 || index >= d->count[0] + d->count[1]) return NULL;
    if (index < 2 * pair) return d->addresses[index % 2][index / 2];
    return d->addresses[d->count[1] > pair][index - pair];
}
static int tcp_dial_error(Dial *d) { return d->error; }
static intptr_t tcp_take(Dial *d) {
    intptr_t result = d->winner;
    d->winner = -1;
    return result;
}
static int dial_check(Dial *d, uint64_t now) {
    for (int i = 0; i < d->live;) {
        int result = tcp_wait(d->active[i], 2, 0);
        if (!result) { ++i; continue; }
        intptr_t fd = d->active[i];
        d->active[i] = d->active[--d->live];
        if (result > 0) {
            d->winner = fd;
            return DIAL_OK;
        }
        tcp_close(fd);
        d->error = -result;
        d->next = d->minimum;
    }
    if (now >= d->next && (!d->queries[0] || now >= d->grace)) {
        int side = d->prefer;
        if (d->used[side] == d->count[side]) side = !side;
        if (d->used[side] < d->count[side]) {
            const char *address = d->addresses[side][d->used[side]++];
            d->prefer = !side;
            d->minimum = now + FAILURE_DELAY;
            intptr_t fd = tcp_connect(address, d->port);
            if (fd < 0) {
                d->error = (int)-fd;
                d->next = d->minimum;
            } else {
                d->active[d->live++] = fd;
                d->next = now + ATTEMPT_DELAY;
            }
        }
    }
    return !d->live && !d->queries[0] && !d->queries[1] &&
           d->used[0] == d->count[0] && d->used[1] == d->count[1]
        ? DIAL_SOCKET : DIAL_PENDING;
}
static int tcp_advance(Dial *d, int budget) {
    if (d->status) return d->status;
    uint64_t now = SDL_GetTicks();
    dial_answers(d, now);
    bool resolving = d->queries[0] || d->queries[1];
    if (!resolving) {
        if (!d->count[0] && !d->count[1]) return DIAL_LOOKUP;
        if (!d->port) return DIAL_OK;
    }
    if (d->port) {
        int status = dial_check(d, now);
        if (status != DIAL_PENDING) return status;
    }
    // Wait on all contenders, without consuming SO_ERROR until dial_check.
    // Pending DNS cannot wake poll, so shorten that wait while a lookup runs.
    if (resolving && budget > 2) budget = 2;
    if (d->next > now && d->next - now < (uint64_t)budget) budget = (int)(d->next - now);
    if (d->live) dial_wait(d->active, d->live, budget);
    else SDL_Delay((Uint32)budget);
    return DIAL_PENDING;
}
