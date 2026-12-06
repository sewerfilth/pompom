#include "store.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"
#include "prand.h"

#if !defined(__SWITCH__)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include "../../shared/win_posix.h"
#include <process.h> /* _exit */
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
/* libSystem; no public header */
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define PP_CS_OPS_CDHASH 5
#endif
#ifndef O_BINARY
#define O_BINARY 0  /* POSIX has no text/binary distinction; Windows defaults to text mode without this */
#endif

#ifdef POMPOM_CHAIN_TESTING
int pompom_chain_crash_at;
static void crash_point(void) {
    if (pompom_chain_crash_at && --pompom_chain_crash_at == 0) _exit(77);
}
#else
#define crash_point() ((void)0)
#endif

#ifdef _WIN32
/* rename() on Windows fails if the destination exists (unlike POSIX
 * rename, which atomically replaces it) — MoveFileExA with
 * MOVEFILE_REPLACE_EXISTING is the actual atomic-replace primitive
 * there. Same shape as cage.c's own Windows rename workaround. */
static int atomic_replace(const char *from, const char *to) {
    return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : -1;
}
/* Exclusive, non-blocking lock on the whole file — LockFileEx's
 * nearest equivalent to flock(LOCK_EX | LOCK_NB). */
static int lock_exclusive_nb(int fd) {
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ov = {0};
    return LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                       MAXDWORD, MAXDWORD, &ov) ? 0 : -1;
}
#else
static int atomic_replace(const char *from, const char *to) {
    return rename(from, to);
}
static int lock_exclusive_nb(int fd) {
    return flock(fd, LOCK_EX | LOCK_NB);
}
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
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0600);
    if (fd < 0) goto done;
    crash_point();
    if (write_all(fd, f, flen / 2) != 0) goto done;
    crash_point();
    if (write_all(fd, f + flen / 2, flen - flen / 2) != 0 || pp_full_sync(fd) != 0) goto done;
    crash_point();
    /* Close before the rename: Windows (unlike POSIX) refuses to
     * rename/replace a file while a handle opened via _open is still
     * held against it — MoveFileEx fails with a sharing violation.
     * POSIX doesn't care either way, so closing early is harmless
     * there and required here. */
    close(fd);
    fd = -1;
    if (atomic_replace(tmp, path) != 0) goto done;
    crash_point();
    ok = 0;
#ifndef _WIN32
    /* fsync the containing directory so the rename itself survives a
     * crash, not just the file's own contents. NTFS's own metadata
     * journal (plus MOVEFILE_WRITE_THROUGH above) covers the same
     * guarantee on Windows — opening a directory with the CRT's
     * _open/O_RDONLY, which is what this would otherwise need, isn't
     * supported there (it needs CreateFile with backup semantics). */
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) slash[slash == dir] = 0; else strcpy(dir, ".");
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
#else
    (void)dir;
#endif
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
    int fd = open(lock, O_RDWR | O_CREAT | O_BINARY, 0600);
    if (fd >= 0 && lock_exclusive_nb(fd) != 0) { close(fd); fd = -1; }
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
#elif defined(_WIN32)
    if (GetModuleFileNameA(NULL, exe, sizeof(exe)) == 0) return kind;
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
