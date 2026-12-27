#pragma once
// The runtime owns a duplicate socket, never a Chez buffer. The original
// socket remains with the worker for ordinary nonblocking readiness waits.
#ifdef MOI_MACOS
#include <dlfcn.h>
static void *(*moi_tls_start)(intptr_t, const char *, const char *, int64_t);
static int64_t (*moi_tls_profile)(const char *, uint16_t, const char *, uint32_t,
    const unsigned char *, size_t, const unsigned char *, size_t, const unsigned char *, size_t);
static int (*moi_tls_manage)(int64_t, int);
static int (*moi_tls_poll)(void *, int);
static int (*moi_tls_io)(void *, int, unsigned char *, int);
static void (*moi_tls_free)(void *);
static bool tls_load(void) {
    static void *lib;
    if (!lib) lib = dlopen("@executable_path/../Frameworks/libmoi_tls.dylib", RTLD_LOCAL | RTLD_NOW);
    if (!lib) lib = dlopen("@executable_path/lib/libmoi_tls.dylib", RTLD_LOCAL | RTLD_NOW);
    if (!lib) return false;
#define LOAD(f) do { *(void **)(&f) = dlsym(lib, #f); if (!f) return false; } while (0)
    LOAD(moi_tls_start);
    LOAD(moi_tls_profile);
    LOAD(moi_tls_manage);
    LOAD(moi_tls_poll);
    LOAD(moi_tls_io);
    LOAD(moi_tls_free);
#undef LOAD
    return true;
}
#else
extern void *moi_tls_start(intptr_t, const char *, const char *, int64_t);
extern int64_t moi_tls_profile(const char *, uint16_t, const char *, uint32_t,
    const unsigned char *, size_t, const unsigned char *, size_t, const unsigned char *, size_t);
extern int moi_tls_manage(int64_t, int);
extern int moi_tls_poll(void *, int);
extern int moi_tls_io(void *, int, unsigned char *, int);
extern void moi_tls_free(void *);
static bool tls_load(void) { return true; }
#endif
static bool tls_ready;
static int tls_transfer(void *session, int op, unsigned char *data, int offset, int count) {
    return moi_tls_io(session, op, data ? data + offset : NULL, count);
}
