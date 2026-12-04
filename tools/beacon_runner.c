/* pompom_beacon_runner — a beacon alone in its own process.
 *
 * Links only libpompom_beacon.a: this binary never sees a root key and the
 * linker can prove it. Run it under whatever your platform's sandboxing
 * calls it (seatbelt, seccomp, a jail, a VM) — this file applies a
 * best-effort one of its own below, but that is not what makes the
 * separation real; the process boundary and the flat-byte protocol are.
 *
 * Protocol on stdin/stdout, all integers big-endian:
 *   stdin  once:     assignment, sizeof(pompom_beacon_assignment_t) bytes
 *   stdin  per msg:   len:4 | pkt[len]            (EOF or len==0 ends the run)
 *   stdout per report: len:4 | report[len]
 * Nothing else is read from or written to either stream.
 */
#include "pompom/beacon.h"
#include "pompom/blake3.h"

#if !defined(_WIN32) && !defined(__SWITCH__)

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sandbox.h>
#elif defined(__linux__)
#include <sys/prctl.h>
#include <linux/seccomp.h>
#endif

static void apply_sandbox(void) {
#if defined(__APPLE__)
    /* Best effort: no network, no writes outside /tmp. stdio is already
     * open and is not affected by either restriction. Failure is ignored —
     * a beacon that cannot be sandboxed still holds no key, by the linker.
     * sandbox_init itself has had no replacement API since it was
     * deprecated in macOS 10.8; this is still the way to ask. */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    (void)sandbox_init("no-network", SANDBOX_NAMED, NULL);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
#elif defined(__linux__)
    /* SECCOMP_MODE_STRICT: only read, write, _exit and sigreturn on the
     * already-open fds. Set last — nothing after this may need another
     * syscall other than those. */
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
#endif
}

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0) return -1;
        if (r == 0) return 0;      /* EOF */
        p += r; n -= (size_t)r;
    }
    return 1;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

int main(void) {
    pompom_beacon_assignment_t a;
    if (read_all(0, &a, sizeof(a)) != 1) return 1;

    /* allocate the beacon's buffers before sandboxing: SECCOMP_MODE_STRICT
     * (Linux) allows only read, write, _exit and sigreturn on an
     * already-open fd, not the brk/mmap a first calloc this size may need */
    pompom_beacon_t *b = pompom_beacon_open(&a);
    pompom_wipe(&a, sizeof(a));
    if (!b) return 1;

    apply_sandbox();

    for (;;) {
        uint8_t lenb[4];
        int r = read_all(0, lenb, 4);
        if (r != 1) break;
        uint32_t len = (uint32_t)lenb[0] << 24 | (uint32_t)lenb[1] << 16 |
                      (uint32_t)lenb[2] << 8 | lenb[3];
        if (!len || len > POMPOM_SET_MAX_PACKET) break;
        uint8_t pkt[POMPOM_SET_MAX_PACKET];
        if (read_all(0, pkt, len) != 1) break;
        pompom_beacon_push(b, pkt, len);

        uint8_t report[POMPOM_SET_MAX_PACKET];
        size_t n;
        while ((n = pompom_beacon_report(b, report)) != 0) {
            uint8_t out[4] = { (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n };
            if (write_all(1, out, 4) != 0 || write_all(1, report, n) != 0) goto done;
        }
    }
done:
    /* Not pompom_beacon_close(b): under SECCOMP_MODE_STRICT, free() of a
     * large allocation may try munmap, which that filter forbids. The
     * process is exiting either way; the kernel reclaims the memory. */
    _exit(0);
}

#else  /* no process backend on this platform (pompom/beacon_proc.h never
        * spawns this binary here; it is a stub only so cross-builds that
        * glob every source file, such as the libnx build, still link) */
int main(void) { return 1; }
#endif
