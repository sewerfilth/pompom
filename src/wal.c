#include "pompom/wal.h"
#include "pompom/blake3.h"

#include <stddef.h>

#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#ifdef _WIN32
  /* windows-msvc: POSIX file I/O via the shared shim (open/read/write/lseek/fsync/ftruncate/pread/…) */
  #include "../../shared/win_posix.h"
#else
  #include <unistd.h>
#endif
#ifndef O_BINARY
#define O_BINARY 0  /* POSIX has no text/binary distinction; Windows defaults to text mode without this */
#endif

/* libnx newlib declares pread/pwrite but doesn't implement them — provide implementations */
#if defined(__SWITCH__)
ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    off_t old = lseek(fd, 0, SEEK_CUR);
    if (lseek(fd, offset, SEEK_SET) == (off_t)-1) return -1;
    ssize_t n = read(fd, buf, count);
    lseek(fd, old, SEEK_SET);
    return n;
}
ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    off_t old = lseek(fd, 0, SEEK_CUR);
    if (lseek(fd, offset, SEEK_SET) == (off_t)-1) return -1;
    ssize_t n = write(fd, buf, count);
    lseek(fd, old, SEEK_SET);
    return n;
}
#endif

#define WAL_HDR_SZ   8
#define WAL_VERSION  3  /* v3: entry gained `backend`, so recovery restores the actual keystream backend instead of defaulting to BLAKE3 */

typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  reserved[3];
} wal_hdr_t;

/*
 * WAL entry: the rolling state, then 16 bytes of its BLAKE3 hash.
 * The entry holds a live key: the file is created owner-only. Restoring an
 * older entry on the sending side would repeat keystream — see pompom_wal_recover.
 */
typedef struct {
    uint8_t  key[POMPOM_KEY_SIZE];
    uint8_t  nonce[POMPOM_NONCE_SIZE];
    uint64_t block;
    uint64_t generation;
    uint8_t  backend;
    uint8_t  check[16];
} wal_entry_t;

#define WAL_ENTRY_SZ ((int)sizeof(wal_entry_t))

struct pompom_wal {
    int    fd;
    size_t count;
};

pompom_wal_t *pompom_wal_open(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_BINARY, 0600);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return NULL; }

    size_t count = 0;

    if (st.st_size == 0) {
        wal_hdr_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic   = POMPOM_WAL_MAGIC;
        hdr.version = WAL_VERSION;
        if (write(fd, &hdr, WAL_HDR_SZ) != WAL_HDR_SZ) {
            close(fd); return NULL;
        }
        fsync(fd);
    } else if ((size_t)st.st_size < WAL_HDR_SZ) {
        close(fd); return NULL;
    } else {
        wal_hdr_t hdr;
        if (pread(fd, &hdr, WAL_HDR_SZ, 0) != WAL_HDR_SZ) {
            close(fd); return NULL;
        }
        if (hdr.magic != POMPOM_WAL_MAGIC || hdr.version != WAL_VERSION) {
            close(fd); return NULL;
        }
        count = ((size_t)st.st_size - WAL_HDR_SZ) / WAL_ENTRY_SZ;
    }

    pompom_wal_t *wal = malloc(sizeof(*wal));
    if (!wal) { close(fd); return NULL; }
    wal->fd    = fd;
    wal->count = count;
    return wal;
}

void pompom_wal_close(pompom_wal_t *wal) {
    if (!wal) return;
    fsync(wal->fd);
    close(wal->fd);
    free(wal);
}

static void wal_check(const wal_entry_t *e, uint8_t out[16]) {
    pompom_b3_hash(e, offsetof(wal_entry_t, check), out, 16);
}

int pompom_wal_checkpoint(pompom_wal_t *wal, const pompom_state_t *st) {
    wal_entry_t e;
    memset(&e, 0, sizeof(e));
    memcpy(e.key, st->key, sizeof(e.key));
    memcpy(e.nonce, st->nonce, sizeof(e.nonce));
    e.block = st->block;
    e.generation = st->generation;
    e.backend = st->backend;
    wal_check(&e, e.check);

    off_t pos = WAL_HDR_SZ + (off_t)wal->count * WAL_ENTRY_SZ;
    int ok = pwrite(wal->fd, &e, WAL_ENTRY_SZ, pos) == WAL_ENTRY_SZ && fsync(wal->fd) == 0;
    pompom_wipe(&e, sizeof(e));
    if (!ok)
        return -1;
    wal->count++;
    return 0;
}

int pompom_wal_recover(pompom_wal_t *wal, pompom_state_t *st) {
    for (size_t i = wal->count; i > 0; i--) {
        wal_entry_t e;
        uint8_t want[16];
        off_t pos = WAL_HDR_SZ + (off_t)(i - 1) * WAL_ENTRY_SZ;
        if (pread(wal->fd, &e, WAL_ENTRY_SZ, pos) != WAL_ENTRY_SZ)
            continue;
        wal_check(&e, want);
        if (memcmp(e.check, want, 16) != 0)
            continue;
        memcpy(st->key, e.key, sizeof(e.key));
        memcpy(st->nonce, e.nonce, sizeof(e.nonce));
        st->block = e.block;
        st->generation = e.generation;
        st->backend = e.backend;
        pompom_wipe(&e, sizeof(e));
        return 0;
    }
    return -1;
}

int pompom_wal_truncate(pompom_wal_t *wal) {
    if (ftruncate(wal->fd, WAL_HDR_SZ) < 0) return -1;
    wal->count = 0;
    return 0;
}

size_t pompom_wal_count(const pompom_wal_t *wal) {
    return wal->count;
}
