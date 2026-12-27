// Exercise actual worker ownership with a stalled, deterministic DNS fixture.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static atomic_int blocked = 1;
static int fixture_lookup(const char *name, const char *service,
                          const struct addrinfo *hints, struct addrinfo **answers) {
    while (atomic_load(&blocked)) sched_yield();
    if (hints->ai_flags & AI_NUMERICHOST) {
        assert(!strcmp(name, "::1") || !strcmp(name, "127.0.0.1"));
    } else {
        if (!strcmp(name, "missing.test")) return EAI_NONAME;
        assert(!strcmp(name, "service.test"));
        name = hints->ai_family == AF_INET ? "192.0.2.1" : "2001:db8::1";
    }
    struct addrinfo numeric = *hints;
    numeric.ai_flags = AI_NUMERICHOST;
    return getaddrinfo(name, service, &numeric, answers);
}
#define getaddrinfo fixture_lookup
#include "../native/moi_resolver.h"
#undef getaddrinfo

static void verify(const char *name, int family, const char *expected) {
    Lookup *query = lookup_start(name, family);
    assert(query);
    while (!lookup_done(query)) sched_yield();
    if (!expected) assert(query->error == EAI_NONAME && !query->count);
    else assert(!query->error && query->count == 1 && !strcmp(query->addresses[0], expected));
    lookup_drop(query);
}
int main(void) {
    alarm(10);
    char name[] = "service.test";
    for (int i = 0; i < MAX_LOOKUPS; ++i) {
        Lookup *query = lookup_start(name, AF_INET);
        assert(query && !lookup_done(query));
        lookup_drop(query); // the caller times out while the OS still owns its call
    }
    assert(!lookup_start(name, AF_INET6));
    name[0] = 'X';
    atomic_store(&blocked, 0);
    while (atomic_load(&running_lookups)) sched_yield();
    assert(!loopback_name("notlocalhost") && !loopback_name("localhost.example"));
    verify("localhost", AF_INET, "127.0.0.1");
    verify("demo.LOCALHOST.", AF_INET6, "::1");
    verify("service.test", AF_INET, "192.0.2.1");
    verify("service.test", AF_INET6, "2001:db8::1");
    verify("missing.test", AF_INET, NULL);
    while (atomic_load(&running_lookups)) sched_yield();
    puts("PASS bounded resolver, late answers and worker reclamation");
}
