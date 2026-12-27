#pragma once
// A platform lookup can outlast the caller's deadline. Limit outstanding
// calls globally. A resolver owns its copy of the input and never calls
// Chez, SDL, or the app, even if it finishes after shutdown.
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
typedef volatile LONG LookupCounter;
static int lookup_add(LookupCounter *value, int delta) {
    return InterlockedExchangeAdd(value, delta) + delta;
}
#else
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
typedef atomic_int LookupCounter;
static int lookup_add(LookupCounter *value, int delta) {
    return atomic_fetch_add(value, delta) + delta;
}
#endif

enum { MAX_LOOKUPS = 8, PER_FAMILY = 8 };
typedef struct {
    LookupCounter refs, done;
    char name[255], addresses[PER_FAMILY][INET6_ADDRSTRLEN];
    int family, count, error;
} Lookup;

static LookupCounter running_lookups;
static void lookup_drop(Lookup *query) {
    if (query && lookup_add(&query->refs, -1) == 0) free(query);
}
static bool lookup_done(Lookup *query) {
    return !query || lookup_add(&query->done, 0) != 0;
}
// RFC 6761 section 6.3. Never expose a loopback name to the network,
// even on systems whose hosts file provides only one address family.
static bool loopback_name(const char *name) {
    size_t n = strlen(name);
    if (n && name[n - 1] == '.') --n;
    if (n < 9 || (n > 9 && name[n - 10] != '.')) return false;
    for (size_t i = 0; i < 9; ++i) {
        char c = name[n - 9 + i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != "localhost"[i]) return false;
    }
    return true;
}
static void lookup_addresses(Lookup *query) {
    struct addrinfo hints = {0}, *answers = NULL;
    hints.ai_family = query->family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const char *name = query->name;
    if (loopback_name(name)) {
        hints.ai_flags = AI_NUMERICHOST;
        name = query->family == AF_INET ? "127.0.0.1" : "::1";
    }
    query->error = getaddrinfo(name, NULL, &hints, &answers);
    if (query->error) return;
    for (struct addrinfo *p = answers; p && query->count < PER_FAMILY; p = p->ai_next) {
        if (!p->ai_addr || p->ai_family != query->family) continue;
        const void *address;
        if (p->ai_family == AF_INET) {
            address = &((struct sockaddr_in *)p->ai_addr)->sin_addr;
        } else {
            const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)p->ai_addr;
            // Do not silently drop a required interface index.
            if (v6->sin6_scope_id) continue;
            address = &v6->sin6_addr;
        }
        char *slot = query->addresses[query->count];
        if (!inet_ntop(p->ai_family, address, slot, INET6_ADDRSTRLEN)) continue;
        int i = 0;
        while (i < query->count && strcmp(query->addresses[i], slot)) ++i;
        if (i == query->count) ++query->count;
    }
    if (answers) freeaddrinfo(answers);
    if (!query->count) query->error = EAI_NONAME;
}
#ifdef _WIN32
static unsigned __stdcall lookup_worker(void *arg) {
    Lookup *query = arg;
    WSADATA data;
    query->error = WSAStartup(MAKEWORD(2, 2), &data);
    if (!query->error) {
        lookup_addresses(query);
        WSACleanup();
    }
#else
static void *lookup_worker(void *arg) {
    Lookup *query = arg;
    lookup_addresses(query);
#endif
    lookup_add(&query->done, 1);
    lookup_drop(query);
    lookup_add(&running_lookups, -1);
    return 0;
}
static Lookup *lookup_start(const char *name, int family) {
    if (strlen(name) >= sizeof(((Lookup *)0)->name)) return NULL;
    if (lookup_add(&running_lookups, 1) > MAX_LOOKUPS) {
        lookup_add(&running_lookups, -1);
        return NULL;
    }
    Lookup *query = calloc(1, sizeof(*query));
    if (query) {
        query->refs = 2;  // worker and caller
        query->family = family;
        memcpy(query->name, name, strlen(name) + 1);
#ifdef _WIN32
        uintptr_t handle = _beginthreadex(NULL, 0, lookup_worker, query, 0, NULL);
        if (handle) {
            CloseHandle((HANDLE)handle);
            return query;
        }
#else
        pthread_t thread;
        pthread_attr_t attr;
        if (!pthread_attr_init(&attr)) {
            int error = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (!error) error = pthread_create(&thread, &attr, lookup_worker, query);
            pthread_attr_destroy(&attr);
            if (!error) return query;
        }
#endif
        free(query);
    }
    lookup_add(&running_lookups, -1);
    return NULL;
}
