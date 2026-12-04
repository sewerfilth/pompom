#include "pompom/chain.h"
#include "pompom/blake3.h"
#include "prand.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32) && !defined(__SWITCH__)
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#define MAX_PKTS  (POMPOM_SET_MAX_CHUNKS + POMPOM_SET_MAX_BEACONS)
#define QUEUE_SETS 4
#define LOG_BODY  (8 + 8 + 8 + POMPOM_SET_ID + 32 + 8)
#define LOG_ENTRY (LOG_BODY + 32)

typedef struct { uint16_t len; uint8_t beacon; uint8_t pkt[POMPOM_SET_MAX_PACKET]; } outpkt_t;

/* Everything a commit replaces at once. Stored encrypted; local format. */
typedef struct {
    uint32_t role, beacons;
    uint8_t  id[POMPOM_CHAIN_ID];
    uint64_t generation;
    uint8_t  root[32], root_mask[32];     /* root is never held in the clear */
    uint64_t log_count;
    uint8_t  log_head[32];
    uint8_t  scar[POMPOM_CHAIN_SCARS][32];
    /* sender: the unacked set */
    uint32_t npkts;
    uint8_t  set_id[POMPOM_SET_ID], half[32], fresh[32];
    /* receiver: the committed message and its ack */
    uint32_t has_msg, msg_len, has_ack;
    uint8_t  msg_id[POMPOM_SET_ID];
    uint8_t  ack[POMPOM_CHAIN_ACK];
    uint8_t  msg[POMPOM_SET_MAX_MSG];
    outpkt_t out[MAX_PKTS];
} state_t;

typedef struct {
    uint8_t  used;
    uint8_t  set_id[POMPOM_SET_ID];
    uint8_t  root[32], sealed[POMPOM_SET_SEALED];
    uint16_t count, applied;
    uint32_t total_len;
    uint64_t have, age;                    /* bit i = chunk i held */
    uint8_t  chain[32];                    /* set generation `applied` */
    uint8_t  data[POMPOM_SET_MAX_CHUNKS][POMPOM_SET_CHUNK];   /* scrambled */
} queued_t;

struct pompom_chain {
    state_t  st;
    uint8_t  psk[32];
    uint8_t  caller[32];
    uint64_t clock;
    int      lock_fd;
    char     path[1024];
    queued_t q[QUEUE_SETS];
};

/* ---- small helpers ---- */

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}
static void xor_into(uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) a[i] ^= b[i];
}

/* out = BLAKE3_keyed(key, label:8 ‖ a ‖ b) */
static void kdf(const uint8_t key[32], const char *label, const void *a, size_t an,
                const void *b, size_t bn, uint8_t *out, size_t outn) {
    uint8_t m[8 + 256] = {0};
    memcpy(m, label, strnlen(label, 8));
    if (an) memcpy(m + 8, a, an);
    if (bn) memcpy(m + 8 + an, b, bn);
    pompom_b3_keyed(key, m, 8 + an + bn, 0, out, outn);
    pompom_wipe(m, sizeof(m));
}

static void root_get(const pompom_chain_t *c, uint8_t out[32]) {
    memcpy(out, c->st.root, 32);
    xor_into(out, c->st.root_mask, 32);
}

/* Store the root under a fresh mask. */
static int root_set(state_t *s, const uint8_t root[32]) {
    if (pp_fill_random(s->root_mask, 32) != 0) return -1;
    memcpy(s->root, root, 32);
    xor_into(s->root, s->root_mask, 32);
    return 0;
}

static void arrival_key(const pompom_chain_t *c, unsigned index, uint8_t key[32]) {
    uint8_t root[32], m[9];
    root_get(c, root);
    put64(m, c->st.generation);
    m[8] = (uint8_t)index;
    kdf(root, "arrival", m, sizeof(m), NULL, 0, key, 32);
    pompom_wipe(root, 32);
}

/* sealed = (set key wrapped ‖ fresh ‖ commitment) encrypted ‖ tag, under the
 * root alone: a beacon cannot read or forge it. */
static void sealed_tag(const uint8_t sk[32], const pompom_setpkt_t *m,
                       const uint8_t ct[96], uint8_t tag[16]) {
    uint8_t b[8 + 2 + 4 + 32 + 96];
    put64(b, m->generation);
    b[8] = (uint8_t)(m->count >> 8); b[9] = (uint8_t)m->count;
    for (int i = 0; i < 4; i++) b[10 + i] = (uint8_t)(m->total_len >> (24 - 8 * i));
    memcpy(b + 14, m->root, 32);
    memcpy(b + 46, ct, 96);
    kdf(sk, "tag", b, sizeof(b), NULL, 0, tag, 16);
}

static void aont_pad(const uint8_t *cipher, size_t len, const uint8_t set_id[16],
                     uint8_t digest[32], uint8_t pad[32]) {
    uint8_t m[48];
    pompom_b3_derive("pompom 2 set body", cipher, len, digest, 32);
    memcpy(m, set_id, 16);
    memcpy(m + 16, digest, 32);
    pompom_b3_derive("pompom 2 all or nothing", m, sizeof(m), pad, 32);
}

static void chain_step(uint8_t state[32], unsigned i, const uint8_t leaf[32]) {
    uint8_t n = (uint8_t)i;
    kdf(state, "step", &n, 1, leaf, 32, state, 32);
}

static void chunk_xor(const uint8_t key[32], const char *label, unsigned i,
                      uint8_t *data, size_t len) {
    uint8_t ks[POMPOM_SET_CHUNK], n = (uint8_t)i;
    kdf(key, label, &n, 1, NULL, 0, ks, len);
    xor_into(data, ks, len);
    pompom_wipe(ks, len);
}

/* ---- storage ---- */

static int full_sync(int fd) {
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

static void store_keys(const uint8_t psk[32], uint8_t enc[32], uint8_t mac[32],
                       uint8_t log[32]) {
    uint8_t k[96];
    pompom_b3_derive("pompom 2 chain storage", psk, 32, k, sizeof(k));
    memcpy(enc, k, 32); memcpy(mac, k + 32, 32); memcpy(log, k + 64, 32);
    pompom_wipe(k, sizeof(k));
}

/* file = "PPC2" ‖ nonce:16 ‖ E(state) ‖ mac:32. A fresh nonce every write:
 * no two versions of the file share bytes. */
#define FILE_LEN (4 + 16 + sizeof(state_t) + 32)

#ifdef POMPOM_CHAIN_TESTING
int pompom_chain_crash_at;      /* test hook: _exit at the n-th storage step */
int pompom_chain_bad_commit;    /* test hook: seal a set that cannot converge */
static void crash_point(void) {
    if (pompom_chain_crash_at && --pompom_chain_crash_at == 0) _exit(77);
}
#else
#define crash_point() ((void)0)
#endif

static int state_save(const pompom_chain_t *c, const state_t *s, const char *path) {
    uint8_t enc[32], mac[32], log[32];
    uint8_t *f = malloc(FILE_LEN);
    char tmp[1100], dir[1024];
    int ok = -1, fd = -1;
    if (!f) return -1;
    store_keys(c->psk, enc, mac, log);
    memcpy(f, "PPC2", 4);
    if (pp_fill_random(f + 4, 16) != 0) goto done;
    uint8_t *body = f + 20;
    pompom_b3_keyed(enc, f + 4, 16, 0, body, sizeof(*s));
    xor_into(body, (const uint8_t *)s, sizeof(*s));
    pompom_b3_keyed(mac, f, 20 + sizeof(*s), 0, body + sizeof(*s), 32);

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) goto done;
    crash_point();
    if (write_all(fd, f, FILE_LEN / 2) != 0) goto done;
    crash_point();
    if (write_all(fd, f + FILE_LEN / 2, FILE_LEN - FILE_LEN / 2) != 0 || full_sync(fd) != 0)
        goto done;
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
    pompom_wipe(enc, 32); pompom_wipe(mac, 32); pompom_wipe(log, 32);
    free(f);
    return ok;
}

static int state_load(pompom_chain_t *c) {
    uint8_t enc[32], mac[32], log[32], want[32];
    uint8_t *f = malloc(FILE_LEN + 1);
    int ok = -1;
    FILE *in = fopen(c->path, "rb");
    if (!f || !in || fread(f, 1, FILE_LEN + 1, in) != FILE_LEN) goto done;
    store_keys(c->psk, enc, mac, log);
    pompom_b3_keyed(mac, f, 20 + sizeof(state_t), 0, want, 32);
    if (memcmp(f, "PPC2", 4) || !pompom_ct_eq(want, f + 20 + sizeof(state_t), 32)) goto done;
    pompom_b3_keyed(enc, f + 4, 16, 0, (uint8_t *)&c->st, sizeof(state_t));
    xor_into((uint8_t *)&c->st, f + 20, sizeof(state_t));
    ok = 0;
done:
    if (in) fclose(in);
    pompom_wipe(enc, 32); pompom_wipe(mac, 32); pompom_wipe(log, 32);
    free(f);
    return ok;
}

/* Make *next the committed state. On failure nothing changes. */
static int commit(pompom_chain_t *c, const state_t *next) {
    if (state_save(c, next, c->path) != 0) return -1;
    memcpy(&c->st, next, sizeof(*next));
    return 0;
}

static state_t *state_copy(const pompom_chain_t *c) {
    state_t *s = malloc(sizeof(*s));
    if (s) memcpy(s, &c->st, sizeof(*s));
    return s;
}

static void state_free(state_t *s) {
    if (s) { pompom_wipe(s, sizeof(*s)); free(s); }
}

static void hash_caller(uint8_t out[32]) {
    char exe[1024] = {0};
    memset(out, 0, 32);
#ifdef __APPLE__
    uint32_t n = sizeof(exe);
    if (_NSGetExecutablePath(exe, &n) != 0) return;
#else
    if (readlink("/proc/self/exe", exe, sizeof(exe) - 1) <= 0) return;
#endif
    FILE *f = fopen(exe, "rb");
    if (!f) return;
    if (fseek(f, 0, SEEK_END) == 0) {
        long n2 = ftell(f);
        uint8_t *b = n2 > 0 && n2 < (64L << 20) ? malloc((size_t)n2) : NULL;
        rewind(f);
        if (b && fread(b, 1, (size_t)n2, f) == (size_t)n2) pompom_b3_hash(b, (size_t)n2, out, 32);
        free(b);
    }
    fclose(f);
}

static pompom_chain_t *chain_new(const char *path, const uint8_t psk[32]) {
    char lock[1100];
    if (!path || !psk || strlen(path) >= 1000) return NULL;
    pompom_chain_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    snprintf(c->path, sizeof(c->path), "%s", path);
    memcpy(c->psk, psk, 32);
    snprintf(lock, sizeof(lock), "%s.lock", path);
    c->lock_fd = open(lock, O_RDWR | O_CREAT, 0600);
    if (c->lock_fd < 0 || flock(c->lock_fd, LOCK_EX | LOCK_NB) != 0) {
        if (c->lock_fd >= 0) close(c->lock_fd);
        free(c);
        return NULL;
    }
    hash_caller(c->caller);
    return c;
}

void pompom_chain_close(pompom_chain_t *c) {
    if (!c) return;
    close(c->lock_fd);
    pompom_wipe(c, sizeof(*c));
    free(c);
}

pompom_chain_t *pompom_chain_create(const char *path, int role, const uint8_t psk[32],
                                    const uint8_t id[POMPOM_CHAIN_ID], unsigned beacons) {
    uint8_t m[48], root[32];
    if ((role != POMPOM_CHAIN_SENDER && role != POMPOM_CHAIN_RECEIVER) || !id ||
        !beacons || beacons > POMPOM_SET_MAX_BEACONS)
        return NULL;
    pompom_chain_t *c = chain_new(path, psk);
    if (!c) return NULL;
    if (access(path, F_OK) == 0) goto fail;
    c->st.role = (uint32_t)role;
    c->st.beacons = beacons;
    memcpy(c->st.id, id, POMPOM_CHAIN_ID);
    memcpy(m, psk, 32);
    memcpy(m + 32, id, 16);
    pompom_b3_derive("pompom 2 chain root", m, sizeof(m), root, 32);
    int bad = root_set(&c->st, root);
    pompom_wipe(m, sizeof(m)); pompom_wipe(root, 32);
    if (bad || state_save(c, &c->st, c->path) != 0) goto fail;
    char log[1100];
    snprintf(log, sizeof(log), "%s.log", path);
    unlink(log);
    return c;
fail:
    pompom_chain_close(c);
    return NULL;
}

pompom_chain_t *pompom_chain_open(const char *path, const uint8_t psk[32]) {
    pompom_chain_t *c = chain_new(path, psk);
    if (c && state_load(c) != 0) { pompom_chain_close(c); return NULL; }
    return c;
}

uint64_t pompom_chain_generation(const pompom_chain_t *c) { return c->st.generation; }

/* ---- attempt log ---- */

/* Append at the committed position and update next's head. Written before the
 * state, so a crash in between leaves an unreferenced tail that the next
 * append overwrites. */
static int log_append(const pompom_chain_t *c, state_t *next,
                      const uint8_t set_id[16], int passed) {
    uint8_t enc[32], mac[32], key[32], e[LOG_ENTRY] = {0};
    char path[1100];
    put64(e, next->log_count);
    put64(e + 8, (uint64_t)time(NULL));
    put64(e + 16, c->st.generation);
    memcpy(e + 24, set_id, 16);
    memcpy(e + 40, c->caller, 32);
    e[72] = (uint8_t)passed;
    store_keys(c->psk, enc, mac, key);
    kdf(key, "log", next->log_head, 32, e, LOG_BODY, e + LOG_BODY, 32);
    pompom_wipe(enc, 32); pompom_wipe(mac, 32); pompom_wipe(key, 32);
    snprintf(path, sizeof(path), "%s.log", c->path);
    int fd = open(path, O_WRONLY | O_CREAT, 0600);
    if (fd < 0) return -1;
    int ok = pwrite(fd, e, LOG_ENTRY, (off_t)(next->log_count * LOG_ENTRY)) == LOG_ENTRY &&
             full_sync(fd) == 0;
    close(fd);
    if (!ok) return -1;
    memcpy(next->log_head, e + LOG_BODY, 32);
    next->log_count++;
    return 0;
}

long pompom_chain_attempts(const pompom_chain_t *c, pompom_chain_attempt_t *out, size_t max) {
    uint8_t enc[32], mac[32], key[32], head[32] = {0}, e[LOG_ENTRY], want[32];
    char path[1100];
    uint64_t n = c->st.log_count;
    long result = (long)n;
    size_t kept = max < n ? max : (size_t)n;
    snprintf(path, sizeof(path), "%s.log", c->path);
    FILE *f = fopen(path, "rb");
    if (!f) return n ? -1 : 0;
    store_keys(c->psk, enc, mac, key);
    for (uint64_t i = 0; i < n; i++) {
        if (fread(e, 1, LOG_ENTRY, f) != LOG_ENTRY || get64(e) != i) { result = -1; break; }
        kdf(key, "log", head, 32, e, LOG_BODY, want, 32);
        if (!pompom_ct_eq(want, e + LOG_BODY, 32)) { result = -1; break; }
        memcpy(head, want, 32);
        if (out && i >= n - kept) {
            pompom_chain_attempt_t *a = &out[i - (n - kept)];
            a->seq = i; a->time = get64(e + 8); a->generation = get64(e + 16);
            memcpy(a->set_id, e + 24, 16);
            memcpy(a->caller, e + 40, 32);
            a->passed = e[72];
        }
    }
    if (result >= 0 && !pompom_ct_eq(head, c->st.log_head, 32)) result = -1;
    pompom_wipe(enc, 32); pompom_wipe(mac, 32); pompom_wipe(key, 32);
    fclose(f);
    return result;
}

/* ---- sender ---- */

int pompom_chain_resend(pompom_chain_t *c, pompom_chain_emit_fn emit, void *ctx) {
    if (c->st.role != POMPOM_CHAIN_SENDER || !c->st.npkts || !emit) return POMPOM_CHAIN_REJECTED;
    for (uint32_t i = 0; i < c->st.npkts; i++)
        emit(ctx, c->st.out[i].beacon, c->st.out[i].pkt, c->st.out[i].len);
    return POMPOM_CHAIN_OK;
}

int pompom_chain_seal(pompom_chain_t *c, const void *msg, size_t len,
                      pompom_chain_emit_fn emit, void *ctx) {
    if (c->st.role != POMPOM_CHAIN_SENDER || !emit || len > POMPOM_SET_MAX_MSG || (len && !msg))
        return POMPOM_CHAIN_REJECTED;
    if (c->st.npkts) return POMPOM_CHAIN_BUSY;

    unsigned count = len ? (unsigned)((len + POMPOM_SET_CHUNK - 1) / POMPOM_SET_CHUNK) : 1;
    int depth = pompom_set_depth(count);
    int rc = POMPOM_CHAIN_IO;
    state_t *s = state_copy(c);
    uint8_t *body = calloc(1, len ? len : 1);
    uint8_t (*tree)[32] = calloc(2 * POMPOM_SET_MAX_CHUNKS, 32);
    pompom_setpkt_t *p = calloc(1, sizeof(*p));
    uint8_t ks[32], root[32], sk[32], chain[32], digest[32], pad[32], plain[96], key[32];
    if (!s || !body || !tree || !p) goto done;
    if (pp_fill_random(s->set_id, 16) || pp_fill_random(s->fresh, 32) || pp_fill_random(ks, 32))
        goto done;

    if (len) memcpy(body, msg, len);
    root_get(c, root);
    kdf(root, "chain", s->set_id, 16, NULL, 0, chain, 32);

    /* encrypt chunks; leaves at tree[64..], parents above (heap layout) */
    unsigned width = 1u << depth;
    for (unsigned i = 0; i < count; i++) {
        size_t off = (size_t)i * POMPOM_SET_CHUNK;
        size_t n = i + 1 < count ? POMPOM_SET_CHUNK : len - off;
        chunk_xor(ks, "chunk", i, body + off, n);
        pompom_set_leaf(s->set_id, (uint16_t)i, body + off, n, tree[width + i]);
        chain_step(chain, i, tree[width + i]);
    }
    for (unsigned i = width - 1; i >= 1; i--) pompom_set_node(tree[2 * i], tree[2 * i + 1], tree[i]);

    p->generation = c->st.generation;
    p->beacons = (uint8_t)c->st.beacons;
    memcpy(p->set_id, s->set_id, 16);
    p->count = (uint16_t)count;
    p->total_len = (uint32_t)len;
    memcpy(p->root, tree[1], 32);

    aont_pad(body, len, s->set_id, digest, pad);
    memcpy(plain, ks, 32); xor_into(plain, pad, 32);
    memcpy(plain + 32, s->fresh, 32);
    kdf(chain, "commit", s->set_id, 16, digest, 32, plain + 64, 32);
#ifdef POMPOM_CHAIN_TESTING
    if (pompom_chain_bad_commit) plain[64] ^= 1;
#endif
    kdf(root, "seal", s->set_id, 16, NULL, 0, sk, 32);
    kdf(sk, "stream", NULL, 0, NULL, 0, p->sealed, 96);
    xor_into(p->sealed, plain, 96);
    sealed_tag(sk, p, p->sealed, p->sealed + 96);
    kdf(root, "next", chain, 32, s->fresh, 32, s->half, 32);

    s->npkts = 0;
    p->kind = POMPOM_SET_MANIFEST;
    for (unsigned b = 0; b < c->st.beacons; b++) {
        outpkt_t *o = &s->out[s->npkts++];
        p->beacon = o->beacon = (uint8_t)b;
        arrival_key(c, b, key);
        o->len = (uint16_t)pompom_setpkt_write(p, key, o->pkt);
    }
    p->kind = POMPOM_SET_CHUNKPKT;
    for (unsigned i = 0; i < count; i++) {
        outpkt_t *o = &s->out[s->npkts++];
        size_t off = (size_t)i * POMPOM_SET_CHUNK;
        p->index = (uint16_t)i;
        p->len = (uint16_t)(i + 1 < count ? POMPOM_SET_CHUNK : len - off);
        p->path_len = (uint8_t)depth;
        for (int d = 0; d < depth; d++)
            memcpy(p->path + 32 * d, tree[((width + i) >> d) ^ 1], 32);
        if (p->len) memcpy(p->data, body + off, p->len);
        p->beacon = o->beacon = (uint8_t)(i % c->st.beacons);
        arrival_key(c, p->beacon, key);
        o->len = (uint16_t)pompom_setpkt_write(p, key, o->pkt);
    }

    if (commit(c, s) != 0) goto done;        /* durable before anything leaves */
    rc = pompom_chain_resend(c, emit, ctx);
done:
    pompom_wipe(ks, 32); pompom_wipe(root, 32); pompom_wipe(sk, 32); pompom_wipe(chain, 32);
    pompom_wipe(pad, 32); pompom_wipe(plain, 96); pompom_wipe(key, 32);
    if (body) pompom_wipe(body, len);
    free(body); free(tree); free(p);
    state_free(s);
    return rc;
}

/* ack = set_id:16 ‖ generation:8 ‖ receiver random (padded):32 ‖ tag:32 */
static void collapse(const uint8_t half[32], const uint8_t mine[32], const uint8_t fresh[32],
                     uint64_t generation, uint8_t next_root[32], uint8_t scar[32]) {
    (void)generation;
    kdf(half, "scar", mine, 32, NULL, 0, next_root, 32);
    kdf(next_root, "scarslot", fresh, 32, mine, 32, scar, 32);
}

int pompom_chain_ack(pompom_chain_t *c, const uint8_t *ack, size_t len) {
    uint8_t tag[32], mine[32], next[32], scar[32];
    if (c->st.role != POMPOM_CHAIN_SENDER || !c->st.npkts || !ack || len != POMPOM_CHAIN_ACK ||
        memcmp(ack, c->st.set_id, 16) || get64(ack + 16) != c->st.generation)
        return POMPOM_CHAIN_REJECTED;
    kdf(c->st.half, "acktag", ack, 56, NULL, 0, tag, 32);
    if (!pompom_ct_eq(tag, ack + 56, 32)) return POMPOM_CHAIN_REJECTED;
    kdf(c->st.half, "ackpad", c->st.set_id, 16, NULL, 0, mine, 32);
    xor_into(mine, ack + 24, 32);

    state_t *s = state_copy(c);
    int rc = POMPOM_CHAIN_IO;
    if (!s) return rc;
    collapse(c->st.half, mine, c->st.fresh, c->st.generation, next, scar);
    memcpy(s->scar[c->st.generation % POMPOM_CHAIN_SCARS], scar, 32);
    s->generation++;
    s->npkts = 0;
    pompom_wipe(s->half, 32); pompom_wipe(s->fresh, 32);
    pompom_wipe(s->out, sizeof(s->out));
    if (root_set(s, next) == 0 && log_append(c, s, c->st.set_id, 1) == 0 && commit(c, s) == 0)
        rc = POMPOM_CHAIN_OK;
    pompom_wipe(next, 32); pompom_wipe(mine, 32); pompom_wipe(scar, 32);
    state_free(s);
    return rc;
}

/* ---- receiver: assembler ---- */

int pompom_chain_assignment(const pompom_chain_t *c, unsigned index,
                            pompom_beacon_assignment_t *a) {
    if (c->st.role != POMPOM_CHAIN_RECEIVER || index >= c->st.beacons || !a)
        return POMPOM_CHAIN_REJECTED;
    put64(a->generation, c->st.generation);
    a->index = (uint8_t)index;
    a->count = (uint8_t)c->st.beacons;
    arrival_key(c, index, a->key);
    return POMPOM_CHAIN_OK;
}

static size_t qlen(const queued_t *q, unsigned i) {
    return i + 1u < q->count ? POMPOM_SET_CHUNK : q->total_len - POMPOM_SET_CHUNK * (size_t)i;
}

/* Apply every chunk that is next in line. Each one starts a new set
 * generation, and everything held moves to the new scramble. */
static void advance(queued_t *q) {
    while (q->applied < q->count && (q->have >> q->applied & 1)) {
        uint8_t old[32], leaf[32], plain[POMPOM_SET_CHUNK];
        unsigned i = q->applied;
        size_t n = qlen(q, i);
        memcpy(old, q->chain, 32);
        memcpy(plain, q->data[i], n);
        chunk_xor(old, "queue", i, plain, n);
        pompom_set_leaf(q->set_id, (uint16_t)i, plain, n, leaf);
        chain_step(q->chain, i, leaf);
        for (unsigned j = 0; j < q->count; j++) {
            if (!(q->have >> j & 1)) continue;
            chunk_xor(old, "queue", j, q->data[j], qlen(q, j));
            chunk_xor(q->chain, "queue", j, q->data[j], qlen(q, j));
        }
        q->applied++;
        pompom_wipe(old, 32); pompom_wipe(plain, n);
    }
}

static queued_t *queue_find(pompom_chain_t *c, const uint8_t id[16]) {
    for (int i = 0; i < QUEUE_SETS; i++)
        if (c->q[i].used && memcmp(c->q[i].set_id, id, 16) == 0) return &c->q[i];
    return NULL;
}

int pompom_chain_push(pompom_chain_t *c, unsigned beacon, const uint8_t *pkt, size_t len) {
    pompom_setpkt_t p;
    uint8_t key[32];
    if (c->st.role != POMPOM_CHAIN_RECEIVER || beacon >= c->st.beacons || !pkt)
        return POMPOM_CHAIN_REJECTED;
    /* nothing a beacon says is taken on trust */
    arrival_key(c, beacon, key);
    int bad = pompom_setpkt_read(&p, key, pkt, len);
    pompom_wipe(key, 32);
    if (bad || p.generation != c->st.generation || p.beacon != beacon ||
        p.beacons != c->st.beacons)
        return POMPOM_CHAIN_REJECTED;

    queued_t *q = queue_find(c, p.set_id);
    if (p.kind == POMPOM_SET_MANIFEST) {
        if (!q) {
            uint8_t root[32], sk[32], tag[16];
            root_get(c, root);
            kdf(root, "seal", p.set_id, 16, NULL, 0, sk, 32);
            sealed_tag(sk, &p, p.sealed, tag);
            int ok = pompom_ct_eq(tag, p.sealed + 96, 16);
            if (ok) {
                for (int i = 0; i < QUEUE_SETS; i++)
                    if (!q || !c->q[i].used || (q->used && c->q[i].age < q->age)) q = &c->q[i];
                pompom_wipe(q, sizeof(*q));
                q->used = 1;
                q->age = ++c->clock;
                memcpy(q->set_id, p.set_id, 16);
                memcpy(q->root, p.root, 32);
                memcpy(q->sealed, p.sealed, sizeof(q->sealed));
                q->count = p.count;
                q->total_len = p.total_len;
                kdf(root, "chain", p.set_id, 16, NULL, 0, q->chain, 32);
            }
            pompom_wipe(root, 32); pompom_wipe(sk, 32);
            if (!ok) return POMPOM_CHAIN_REJECTED;
        }
    } else {
        if (!q || p.index >= q->count || (q->have >> p.index & 1) || p.len != qlen(q, p.index) ||
            !pompom_set_path_ok(q->set_id, q->count, p.index, p.data, p.len,
                                p.path, p.path_len, q->root))
            return POMPOM_CHAIN_REJECTED;
        memcpy(q->data[p.index], p.data, p.len);
        chunk_xor(q->chain, "queue", p.index, q->data[p.index], p.len);
        q->have |= (uint64_t)1 << p.index;
        advance(q);
    }
    return q->applied == q->count ? POMPOM_CHAIN_COMPLETE : POMPOM_CHAIN_HELD;
}

int pompom_chain_compile(pompom_chain_t *c) {
    if (c->st.role != POMPOM_CHAIN_RECEIVER) return POMPOM_CHAIN_REJECTED;
    queued_t *q = NULL;
    for (int i = 0; i < QUEUE_SETS; i++)
        if (c->q[i].used && c->q[i].applied == c->q[i].count) { q = &c->q[i]; break; }
    if (!q) return POMPOM_CHAIN_REJECTED;
    if (c->st.has_msg) return POMPOM_CHAIN_BUSY;

    state_t *s = state_copy(c);
    uint8_t *body = malloc(POMPOM_SET_MAX_MSG);
    uint8_t root[32], sk[32], plain[96], digest[32], pad[32], want[32], half[32],
            mine[32], next[32], scar[32];
    int rc = POMPOM_CHAIN_IO;
    if (!s || !body) goto done;

    for (unsigned i = 0; i < q->count; i++) {
        size_t off = (size_t)i * POMPOM_SET_CHUNK, n = qlen(q, i);
        memcpy(body + off, q->data[i], n);
        chunk_xor(q->chain, "queue", i, body + off, n);
    }
    root_get(c, root);
    kdf(root, "seal", q->set_id, 16, NULL, 0, sk, 32);
    kdf(sk, "stream", NULL, 0, NULL, 0, plain, 96);
    xor_into(plain, q->sealed, 96);
    aont_pad(body, q->total_len, q->set_id, digest, pad);
    kdf(q->chain, "commit", q->set_id, 16, digest, 32, want, 32);

    if (!pompom_ct_eq(want, plain + 64, 32)) {
        /* did not converge: record the attempt, burn the set, root unmoved */
        if (log_append(c, s, q->set_id, 0) == 0 && commit(c, s) == 0) rc = POMPOM_CHAIN_FAILED;
        pompom_wipe(q, sizeof(*q));
        goto done;
    }

    xor_into(plain, pad, 32);                          /* the set key */
    for (unsigned i = 0; i < q->count; i++)
        chunk_xor(plain, "chunk", i, body + (size_t)i * POMPOM_SET_CHUNK, qlen(q, i));
    kdf(root, "next", q->chain, 32, plain + 32, 32, half, 32);
    if (pp_fill_random(mine, 32) != 0) goto done;
    collapse(half, mine, plain + 32, c->st.generation, next, scar);

    memcpy(s->ack, q->set_id, 16);
    put64(s->ack + 16, c->st.generation);
    kdf(half, "ackpad", q->set_id, 16, NULL, 0, s->ack + 24, 32);
    xor_into(s->ack + 24, mine, 32);
    kdf(half, "acktag", s->ack, 56, NULL, 0, s->ack + 56, 32);
    s->has_ack = 1;
    s->has_msg = 1;
    s->msg_len = q->total_len;
    memcpy(s->msg_id, q->set_id, 16);
    memset(s->msg, 0, sizeof(s->msg));
    memcpy(s->msg, body, q->total_len);
    memcpy(s->scar[c->st.generation % POMPOM_CHAIN_SCARS], scar, 32);
    s->generation++;
    if (root_set(s, next) != 0 || log_append(c, s, q->set_id, 1) != 0 || commit(c, s) != 0)
        goto done;                                     /* set stays queued; retry */
    /* every other queued set was built on the burned root */
    pompom_wipe(c->q, sizeof(c->q));
    rc = POMPOM_CHAIN_OK;
done:
    pompom_wipe(root, 32); pompom_wipe(sk, 32); pompom_wipe(plain, 96); pompom_wipe(pad, 32);
    pompom_wipe(half, 32); pompom_wipe(mine, 32); pompom_wipe(next, 32); pompom_wipe(scar, 32);
    if (body) pompom_wipe(body, POMPOM_SET_MAX_MSG);
    free(body);
    state_free(s);
    return rc;
}

int pompom_chain_message(const pompom_chain_t *c, void *buf, size_t cap, size_t *len,
                         uint8_t set_id[POMPOM_SET_ID]) {
    if (!c->st.has_msg) return POMPOM_CHAIN_REJECTED;
    size_t n = c->st.msg_len < cap ? c->st.msg_len : cap;
    if (n) memcpy(buf, c->st.msg, n);
    if (len) *len = c->st.msg_len;
    if (set_id) memcpy(set_id, c->st.msg_id, 16);
    return POMPOM_CHAIN_OK;
}

int pompom_chain_consumed(pompom_chain_t *c) {
    if (!c->st.has_msg) return POMPOM_CHAIN_REJECTED;
    state_t *s = state_copy(c);
    if (!s) return POMPOM_CHAIN_IO;
    s->has_msg = 0;
    s->msg_len = 0;
    pompom_wipe(s->msg, sizeof(s->msg));
    int rc = commit(c, s) == 0 ? POMPOM_CHAIN_OK : POMPOM_CHAIN_IO;
    state_free(s);
    return rc;
}

int pompom_chain_last_ack(const pompom_chain_t *c, uint8_t ack[POMPOM_CHAIN_ACK]) {
    if (c->st.role != POMPOM_CHAIN_RECEIVER || !c->st.has_ack) return POMPOM_CHAIN_REJECTED;
    memcpy(ack, c->st.ack, POMPOM_CHAIN_ACK);
    return POMPOM_CHAIN_OK;
}

#else  /* no durable storage backend yet on this platform */
pompom_chain_t *pompom_chain_create(const char *path, int role, const uint8_t psk[32],
                                    const uint8_t id[POMPOM_CHAIN_ID], unsigned beacons) {
    (void)path; (void)role; (void)psk; (void)id; (void)beacons;
    return NULL;
}
pompom_chain_t *pompom_chain_open(const char *path, const uint8_t psk[32]) {
    (void)path; (void)psk;
    return NULL;
}
/* No chain can exist here, so none of these is ever reached with a real one. */
void pompom_chain_close(pompom_chain_t *c) { (void)c; }
uint64_t pompom_chain_generation(const pompom_chain_t *c) { (void)c; return 0; }
int pompom_chain_seal(pompom_chain_t *c, const void *msg, size_t len,
                      pompom_chain_emit_fn emit, void *ctx) {
    (void)c; (void)msg; (void)len; (void)emit; (void)ctx; return POMPOM_CHAIN_IO;
}
int pompom_chain_resend(pompom_chain_t *c, pompom_chain_emit_fn emit, void *ctx) {
    (void)c; (void)emit; (void)ctx; return POMPOM_CHAIN_IO;
}
int pompom_chain_ack(pompom_chain_t *c, const uint8_t *ack, size_t len) {
    (void)c; (void)ack; (void)len; return POMPOM_CHAIN_IO;
}
int pompom_chain_assignment(const pompom_chain_t *c, unsigned index,
                            pompom_beacon_assignment_t *a) {
    (void)c; (void)index; (void)a; return POMPOM_CHAIN_IO;
}
int pompom_chain_push(pompom_chain_t *c, unsigned beacon, const uint8_t *pkt, size_t len) {
    (void)c; (void)beacon; (void)pkt; (void)len; return POMPOM_CHAIN_IO;
}
int pompom_chain_compile(pompom_chain_t *c) { (void)c; return POMPOM_CHAIN_IO; }
int pompom_chain_message(const pompom_chain_t *c, void *buf, size_t cap, size_t *len,
                         uint8_t set_id[POMPOM_SET_ID]) {
    (void)c; (void)buf; (void)cap; (void)len; (void)set_id; return POMPOM_CHAIN_IO;
}
int pompom_chain_consumed(pompom_chain_t *c) { (void)c; return POMPOM_CHAIN_IO; }
int pompom_chain_last_ack(const pompom_chain_t *c, uint8_t ack[POMPOM_CHAIN_ACK]) {
    (void)c; (void)ack; return POMPOM_CHAIN_IO;
}
long pompom_chain_attempts(const pompom_chain_t *c, pompom_chain_attempt_t *out, size_t max) {
    (void)c; (void)out; (void)max; return -1;
}
#endif
