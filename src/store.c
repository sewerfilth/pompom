#include "store.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"
#include "prand.h"

#if !defined(_WIN32) && !defined(__SWITCH__)
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
/* libSystem; no public header */
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define PP_CS_OPS_CDHASH 5
#endif

#ifdef POMPOM_CHAIN_TESTING
int pompom_chain_crash_at;
static void crash_point(void) {
    if (pompom_chain_crash_at && --pompom_chain_crash_at == 0) _exit(77);
}
#else
#define crash_point() ((void)0)
#endif

static void xor_into(uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) a[i] ^= b[i];
}

static void keys(const char magic[4], const uint8_t psk[32], uint8_t enc[32], uint8_t mac[32]) {
    uint8_t k[64];
    char context[32] = "pompom 2 store ";
    memcpy(context + 15, magic, 4);
    pompom_b3_derive(context, psk, 32, k, sizeof(k));
    memcpy(enc, k, 32); memcpy(mac, k + 32, 32);
    pompom_wipe(k, sizeof(k));
}

int pp_full_sync(int fd) {
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
    return fsync(fd);
}

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

int pp_store_write(const char *path, const char magic[4], const uint8_t psk[32],
                   const void *body, size_t len) {
    uint8_t enc[32], mac[32];
    size_t flen = 20 + len + 32;
    uint8_t *f = malloc(flen);
    char tmp[1100], dir[1100];
    int ok = -1, fd = -1;
    if (!f) return -1;
    keys(magic, psk, enc, mac);
    memcpy(f, magic, 4);
    if (pp_fill_random(f + 4, 16) != 0) goto done;     /* no two writes share bytes */
    pompom_b3_keyed(enc, f + 4, 16, 0, f + 20, len);
    xor_into(f + 20, body, len);
    pompom_b3_keyed(mac, f, 20 + len, 0, f + 20 + len, 32);

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) goto done;
    crash_point();
    if (write_all(fd, f, flen / 2) != 0) goto done;
    crash_point();
    if (write_all(fd, f + flen / 2, flen - flen / 2) != 0 || pp_full_sync(fd) != 0) goto done;
    crash_point();
    if (rename(tmp, path) != 0) goto done;
    crash_point();
    ok = 0;
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) slash[slash == dir] = 0; else strcpy(dir, ".");
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
done:
    if (fd >= 0) close(fd);
    pompom_wipe(enc, 32); pompom_wipe(mac, 32);
    free(f);
    return ok;
}

int pp_store_read(const char *path, const char magic[4], const uint8_t psk[32],
                  void *body, size_t len) {
    uint8_t enc[32], mac[32], want[32];
    size_t flen = 20 + len + 32;
    uint8_t *f = malloc(flen + 1);
    FILE *in = fopen(path, "rb");
    int ok = -1;
    keys(magic, psk, enc, mac);
    if (!f || !in || fread(f, 1, flen + 1, in) != flen) goto done;
    pompom_b3_keyed(mac, f, 20 + len, 0, want, 32);
    if (memcmp(f, magic, 4) || !pompom_ct_eq(want, f + 20 + len, 32)) goto done;
    pompom_b3_keyed(enc, f + 4, 16, 0, body, len);
    xor_into(body, f + 20, len);
    ok = 0;
done:
    if (in) fclose(in);
    pompom_wipe(enc, 32); pompom_wipe(mac, 32);
    free(f);
    return ok;
}

int pp_store_lock(const char *path) {
    char lock[1100];
    snprintf(lock, sizeof(lock), "%s.lock", path);
    int fd = open(lock, O_RDWR | O_CREAT, 0600);
    if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); fd = -1; }
    return fd;
}

int pp_caller_id(uint8_t out[32]) {
    char exe[1024] = {0};
    int kind = PP_CALLER_UNKNOWN;
    memset(out, 0, 32);
#ifdef __APPLE__
    uint8_t cd[20];
    if (csops(getpid(), PP_CS_OPS_CDHASH, cd, sizeof(cd)) == 0) {
        pompom_b3_derive("pompom 2 caller cdhash", cd, sizeof(cd), out, 32);
        return PP_CALLER_SIGNED;
    }
    uint32_t n = sizeof(exe);
    if (_NSGetExecutablePath(exe, &n) != 0) return kind;
#else
    if (readlink("/proc/self/exe", exe, sizeof(exe) - 1) <= 0) return kind;
#endif
    FILE *f = fopen(exe, "rb");
    if (!f) return kind;
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        uint8_t *b = size > 0 && size < (64L << 20) ? malloc((size_t)size) : NULL;
        rewind(f);
        if (b && fread(b, 1, (size_t)size, f) == (size_t)size) {
            pompom_b3_hash(b, (size_t)size, out, 32);
            kind = PP_CALLER_FILE;
        }
        free(b);
    }
    fclose(f);
    return kind;
}
#else
typedef int pp_store_unused;   /* no durable storage backend on this platform */
#endif
