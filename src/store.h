#ifndef POMPOM_STORE_H
#define POMPOM_STORE_H
/* Internal: sealed state files, shared by chain and vault. POSIX and
 * Windows (win_posix.h + MoveFileEx/LockFileEx for the two primitives
 * POSIX doesn't share: atomic replace-on-exist, advisory file locking).
 * file = magic:4 ‖ nonce:16 ‖ E(body) ‖ mac:32, replaced atomically. */
#include <stdint.h>
#include <stddef.h>

int  pp_store_write(const char *path, const char magic[4], const uint8_t psk[32],
                    const void *body, size_t len);
int  pp_store_read(const char *path, const char magic[4], const uint8_t psk[32],
                   void *body, size_t len);
/* Take <path>.lock without waiting. Returns the fd, or -1. */
int  pp_store_lock(const char *path);
/* fsync, or F_FULLFSYNC where available (macOS). For a file the caller writes
 * directly, such as the chain's own append-only log. */
int  pp_full_sync(int fd);
/* Who is running: the kernel's code-directory hash on macOS when the binary is
 * signed, else BLAKE3 of the executable file. Returns the kind used. */
#define PP_CALLER_UNKNOWN 0
#define PP_CALLER_SIGNED  1
#define PP_CALLER_FILE    2
int  pp_caller_id(uint8_t out[32]);
#ifdef POMPOM_CHAIN_TESTING
extern int pompom_chain_crash_at;    /* test hook: _exit at the n-th storage step */
#endif
#endif
