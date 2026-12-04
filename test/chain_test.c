/* Chunk sets end to end: beacons, assembler, commit, collapse, log. */
#include "pompom/chain.h"
#include "pompom/blake3.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int pompom_chain_crash_at, pompom_chain_bad_commit;

#define NB 3
#define MAXP (POMPOM_SET_MAX_CHUNKS + POMPOM_SET_MAX_BEACONS)

typedef struct { unsigned n; struct { unsigned b; size_t len; uint8_t p[POMPOM_SET_MAX_PACKET]; } v[MAXP]; } wire_t;

static void capture(void *ctx, unsigned b, const uint8_t *p, size_t len) {
    wire_t *w = ctx;
    w->v[w->n].b = b; w->v[w->n].len = len;
    memcpy(w->v[w->n].p, p, len);
    w->n++;
}

static const uint8_t psk[32] = { 5, 4, 3, 2, 1 };
static const uint8_t cid[16] = "test-chain-0001";
static char dir[256], sp[300], rp[300];

static void wipe_files(void) {
    const char *suf[] = { "", ".log", ".lock", ".tmp" };
    char f[320];
    for (int i = 0; i < 4; i++) {
        snprintf(f, sizeof(f), "%s%s", sp, suf[i]); unlink(f);
        snprintf(f, sizeof(f), "%s%s", rp, suf[i]); unlink(f);
    }
}

static int fresh_pair(pompom_chain_t **s, pompom_chain_t **r) {
    wipe_files();
    *s = pompom_chain_create(sp, POMPOM_CHAIN_SENDER, psk, cid, NB);
    *r = pompom_chain_create(rp, POMPOM_CHAIN_RECEIVER, psk, cid, NB);
    return *s && *r;
}

static void open_beacons(pompom_chain_t *r, pompom_beacon_t *b[NB]) {
    for (unsigned i = 0; i < NB; i++) {
        pompom_beacon_assignment_t a;
        pompom_chain_assignment(r, i, &a);
        b[i] = pompom_beacon_open(&a);
    }
}
static void close_beacons(pompom_beacon_t *b[NB]) {
    for (int i = 0; i < NB; i++) pompom_beacon_close(b[i]);
}

/* packets in the given order → beacons → assembler; the last push result that was not rejected */
static int deliver(pompom_chain_t *r, const wire_t *w, const unsigned *order, unsigned n) {
    pompom_beacon_t *b[NB];
    uint8_t rec[POMPOM_SET_MAX_PACKET];
    int last = POMPOM_CHAIN_REJECTED;
    open_beacons(r, b);
    for (unsigned k = 0; k < n; k++) {
        unsigned i = order ? order[k] : k;
        pompom_beacon_push(b[w->v[i].b], w->v[i].p, w->v[i].len);
        for (unsigned x = 0; x < NB; x++) {
            size_t len;
            while ((len = pompom_beacon_report(b[x], rec)) != 0) {
                int rc = pompom_chain_push(r, x, rec, len);
                if (rc != POMPOM_CHAIN_REJECTED) last = rc;
            }
        }
    }
    close_beacons(b);
    return last;
}

static int receive_ok(pompom_chain_t *s, pompom_chain_t *r, const uint8_t *msg, size_t len) {
    uint8_t ack[POMPOM_CHAIN_ACK];
    uint8_t *out = malloc(POMPOM_SET_MAX_MSG);
    size_t got = 0;
    int ok = pompom_chain_compile(r) == POMPOM_CHAIN_OK &&
             pompom_chain_message(r, out, POMPOM_SET_MAX_MSG, &got, NULL) == 0 &&
             got == len && memcmp(out, msg, len) == 0 &&
             pompom_chain_consumed(r) == 0 &&
             pompom_chain_last_ack(r, ack) == 0 &&
             pompom_chain_ack(s, ack, sizeof(ack)) == 0 &&
             pompom_chain_generation(s) == pompom_chain_generation(r);
    free(out);
    return ok;
}

static uint8_t big[POMPOM_SET_MAX_MSG];

static int test_roundtrip_sizes(void) {
    static const size_t sizes[] = { 0, 1, 1023, 1024, 1025, 5000, 33 * 1024 + 7, POMPOM_SET_MAX_MSG };
    pompom_chain_t *s, *r;
    static wire_t w;
    if (!fresh_pair(&s, &r)) return 0;
    int ok = 1;
    for (int i = 0; i < 8 && ok; i++) {
        w.n = 0;
        ok = pompom_chain_seal(s, big, sizes[i], capture, &w) == 0 &&
             deliver(r, &w, NULL, w.n) == POMPOM_CHAIN_COMPLETE &&
             receive_ok(s, r, big, sizes[i]);
    }
    ok = ok && pompom_chain_attempts(r, NULL, 0) == 8 && pompom_chain_attempts(s, NULL, 0) == 8;
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

/* every arrival order of 3 manifests + 3 chunks */
static unsigned perm[6], perms_ok, perms_total;
static wire_t pw;
static pompom_chain_t *ps, *pr;

static void permute(unsigned depth, unsigned used) {
    if (depth == 6) {
        perms_total++;
        if (deliver(pr, &pw, perm, 6) == POMPOM_CHAIN_COMPLETE) perms_ok++;
        return;
    }
    for (unsigned i = 0; i < 6; i++)
        if (!(used >> i & 1)) { perm[depth] = i; permute(depth + 1, used | 1u << i); }
}

static int test_every_order(void) {
    if (!fresh_pair(&ps, &pr)) return 0;
    pw.n = 0; perms_ok = perms_total = 0;
    pompom_chain_seal(ps, big, 2500, capture, &pw);
    permute(0, 0);
    int ok = pw.n == 6 && perms_total == 720 && perms_ok == 720 && receive_ok(ps, pr, big, 2500);
    pompom_chain_close(ps); pompom_chain_close(pr);
    return ok;
}

static int test_missing_altered(void) {
    pompom_chain_t *s, *r;
    static wire_t w, bad;
    if (!fresh_pair(&s, &r)) return 0;
    w.n = 0;
    pompom_chain_seal(s, big, 7000, capture, &w);
    int ok = 1;
    for (unsigned drop = NB; drop < w.n; drop++) {            /* any one chunk missing */
        unsigned order[MAXP], n = 0;
        for (unsigned i = 0; i < w.n; i++) if (i != drop) order[n++] = i;
        ok &= deliver(r, &w, order, n) != POMPOM_CHAIN_COMPLETE;
        ok &= pompom_chain_compile(r) == POMPOM_CHAIN_REJECTED;
        pompom_chain_close(r); r = pompom_chain_open(rp, psk); /* empty the queue */
    }
    for (unsigned at = 0; at < w.n; at++) {                    /* any packet altered */
        bad = w;
        bad.v[at].p[(at * 131) % bad.v[at].len] ^= 0x20;
        int res = deliver(r, &bad, NULL, bad.n);
        if (at >= NB) ok &= res != POMPOM_CHAIN_COMPLETE;
        pompom_chain_close(r); r = pompom_chain_open(rp, psk);
    }
    ok &= pompom_chain_generation(r) == 0;
    /* forged and duplicate floods change nothing, then the genuine set still lands */
    pompom_beacon_t *b[NB];
    open_beacons(r, b);
    uint8_t junk[900];
    for (int i = 0; i < 3000; i++) {
        pompom_b3_hash(&i, sizeof(i), junk, sizeof(junk));
        ok &= pompom_beacon_push(b[i % NB], junk, 80 + (size_t)i % 800) == POMPOM_BEACON_REJECTED;
        ok &= pompom_chain_push(r, (unsigned)i % NB, junk, 80 + (size_t)i % 800) == POMPOM_CHAIN_REJECTED;
    }
    close_beacons(b);
    unsigned twice[2 * MAXP];
    for (unsigned i = 0; i < w.n; i++) twice[2 * i] = twice[2 * i + 1] = w.n - 1 - i;
    ok &= deliver(r, &w, twice, 2 * w.n) == POMPOM_CHAIN_COMPLETE && receive_ok(s, r, big, 7000);
    /* replaying the completed set is refused by beacons and assembler alike */
    ok &= deliver(r, &w, NULL, w.n) == POMPOM_CHAIN_REJECTED;
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

static int test_collapse(void) {
    pompom_chain_t *s, *r;
    static wire_t a, b, again;
    if (!fresh_pair(&s, &r)) return 0;
    a.n = b.n = again.n = 0;
    int ok = pompom_chain_seal(s, "same words", 10, capture, &a) == 0;
    ok &= pompom_chain_seal(s, "other", 5, capture, &b) == POMPOM_CHAIN_BUSY;
    ok &= pompom_chain_resend(s, capture, &again) == 0 && again.n == a.n &&
          memcmp(again.v[a.n - 1].p, a.v[a.n - 1].p, a.v[a.n - 1].len) == 0;
    ok &= deliver(r, &a, NULL, a.n) == POMPOM_CHAIN_COMPLETE;
    ok &= pompom_chain_compile(r) == 0;
    /* unconsumed message survives a restart, under the same id */
    uint8_t id1[16], id2[16], buf[32], ack[POMPOM_CHAIN_ACK], bad[POMPOM_CHAIN_ACK];
    size_t n;
    ok &= pompom_chain_message(r, buf, sizeof(buf), &n, id1) == 0;
    pompom_chain_close(r); r = pompom_chain_open(rp, psk);
    ok &= r && pompom_chain_message(r, buf, sizeof(buf), &n, id2) == 0 &&
          n == 10 && memcmp(id1, id2, 16) == 0 && pompom_chain_consumed(r) == 0;
    ok &= pompom_chain_last_ack(r, ack) == 0;
    memcpy(bad, ack, sizeof(bad)); bad[40] ^= 1;
    ok &= pompom_chain_ack(s, bad, sizeof(bad)) == POMPOM_CHAIN_REJECTED;
    ok &= pompom_chain_ack(s, ack, sizeof(ack)) == 0;
    ok &= pompom_chain_ack(s, ack, sizeof(ack)) == POMPOM_CHAIN_REJECTED;
    /* one collapse each: a scar at generation 0, same value both ends */
    uint8_t s_scar[8][32], r_scar[8][32];
    uint64_t s_gen[8], r_gen[8];
    unsigned sn = pompom_chain_scars(s, s_scar, s_gen), rn = pompom_chain_scars(r, r_scar, r_gen);
    ok &= sn == 1 && rn == 1 && s_gen[0] == 0 && r_gen[0] == 0 &&
          memcmp(s_scar[0], r_scar[0], 32) == 0;
    /* the same words seal to different bytes */
    ok &= pompom_chain_seal(s, "same words", 10, capture, &b) == 0 &&
          memcmp(a.v[a.n - 1].p, b.v[b.n - 1].p, a.v[a.n - 1].len) != 0;
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

/* authentic packets whose chain does not meet the commitment */
static int test_no_convergence(void) {
    pompom_chain_t *s, *r;
    static wire_t w;
    if (!fresh_pair(&s, &r)) return 0;
    w.n = 0;
    pompom_chain_bad_commit = 1;
    pompom_chain_seal(s, big, 4000, capture, &w);
    pompom_chain_bad_commit = 0;
    pompom_chain_attempt_t at;
    size_t n;
    uint8_t ack[POMPOM_CHAIN_ACK];
    int ok = deliver(r, &w, NULL, w.n) == POMPOM_CHAIN_COMPLETE &&
             pompom_chain_compile(r) == POMPOM_CHAIN_FAILED &&
             pompom_chain_compile(r) == POMPOM_CHAIN_REJECTED &&
             pompom_chain_generation(r) == 0 &&
             pompom_chain_message(r, ack, sizeof(ack), &n, NULL) == POMPOM_CHAIN_REJECTED &&
             pompom_chain_last_ack(r, ack) == POMPOM_CHAIN_REJECTED &&
             pompom_chain_attempts(r, &at, 1) == 1 && !at.passed;
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

/* two sets on the same root: one wins, the other is burned */
static int test_race(void) {
    pompom_chain_t *s, *r;
    static wire_t a, b;
    if (!fresh_pair(&s, &r)) return 0;
    pompom_chain_close(s);
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "cp '%s' '%s.bak'", sp, sp);
    if (system(cmd)) return 0;
    a.n = b.n = 0;
    s = pompom_chain_open(sp, psk);
    pompom_chain_seal(s, "first", 5, capture, &a);
    pompom_chain_close(s);
    snprintf(cmd, sizeof(cmd), "mv '%s.bak' '%s'", sp, sp);
    if (system(cmd)) return 0;
    s = pompom_chain_open(sp, psk);
    pompom_chain_seal(s, "second", 6, capture, &b);
    int ok = deliver(r, &a, NULL, a.n) == POMPOM_CHAIN_COMPLETE &&
             deliver(r, &b, NULL, b.n) == POMPOM_CHAIN_COMPLETE &&
             pompom_chain_compile(r) == 0 && pompom_chain_consumed(r) == 0 &&
             pompom_chain_compile(r) == POMPOM_CHAIN_REJECTED && pompom_chain_generation(r) == 1;
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

/* kill the receiver at every storage step of a commit */
static int test_crash(void) {
    static wire_t w;
    int ok = 1, old = 0, new_ = 0;
    for (int step = 1; step <= 4; step++) {
        pompom_chain_t *s, *r;
        if (!fresh_pair(&s, &r)) return 0;
        w.n = 0;
        pompom_chain_seal(s, big, 3000, capture, &w);
        pompom_chain_close(r);
        pid_t pid = fork();
        if (pid == 0) {
            pompom_chain_t *c = pompom_chain_open(rp, psk);
            if (!c || deliver(c, &w, NULL, w.n) != POMPOM_CHAIN_COMPLETE) _exit(1);
            pompom_chain_crash_at = step;
            pompom_chain_compile(c);
            _exit(2);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        ok &= WIFEXITED(st) && WEXITSTATUS(st) == 77;
        r = pompom_chain_open(rp, psk);
        if (!r) return 0;
        if (pompom_chain_generation(r) == 0) {          /* before the rename: nothing happened */
            old++;
            ok &= deliver(r, &w, NULL, w.n) == POMPOM_CHAIN_COMPLETE && receive_ok(s, r, big, 3000);
        } else {                                        /* after it: all of it happened */
            uint8_t ack[POMPOM_CHAIN_ACK], out[3000];
            size_t n;
            new_++;
            ok &= pompom_chain_message(r, out, sizeof(out), &n, NULL) == 0 && n == 3000 &&
                  memcmp(out, big, n) == 0 && pompom_chain_last_ack(r, ack) == 0 &&
                  pompom_chain_ack(s, ack, sizeof(ack)) == 0;
        }
        ok &= pompom_chain_attempts(r, NULL, 0) == 1;
        pompom_chain_close(s); pompom_chain_close(r);
    }
    return ok && old == 3 && new_ == 1;
}

static int test_log_and_storage(void) {
    pompom_chain_t *s, *r;
    static wire_t w;
    if (!fresh_pair(&s, &r)) return 0;
    int ok = 1;
    for (int i = 0; i < 3; i++) {
        w.n = 0;
        ok &= pompom_chain_seal(s, "entry", 5, capture, &w) == 0 &&
              deliver(r, &w, NULL, w.n) == POMPOM_CHAIN_COMPLETE &&
              receive_ok(s, r, (const uint8_t *)"entry", 5);
    }
    pompom_chain_attempt_t at[3];
    static const uint8_t zero[32];
    ok &= pompom_chain_attempts(r, at, 3) == 3 && at[2].generation == 2 && at[2].passed &&
          memcmp(at[2].caller, zero, 32) != 0;
    ok &= pompom_chain_open(rp, psk) == NULL;           /* held by us */
    char f[320];
    snprintf(f, sizeof(f), "%s.log", rp);
    FILE *h = fopen(f, "r+b");
    fseek(h, 80, SEEK_SET); fputc(0x5A, h); fclose(h);
    ok &= pompom_chain_attempts(r, NULL, 0) == -1;      /* edited */
    ok &= truncate(f, 105) == 0 && pompom_chain_attempts(r, NULL, 0) == -1;   /* cut short */
    pompom_chain_close(r);
    uint8_t wrong[32] = { 6 };
    ok &= pompom_chain_open(rp, wrong) == NULL;
    h = fopen(rp, "r+b");
    fseek(h, 500, SEEK_SET); int ch = fgetc(h); fseek(h, 500, SEEK_SET); fputc(ch ^ 1, h); fclose(h);
    ok &= pompom_chain_open(rp, psk) == NULL;           /* damaged */
    pompom_chain_close(s);
    return ok;
}

/* each beacon on its own thread */
typedef struct { pompom_beacon_t *b; const wire_t *w; unsigned x; int full; } job_t;
static void *beacon_thread(void *p) {
    job_t *j = p;
    for (unsigned i = 0; i < j->w->n; i++)
        if (j->w->v[i].b == j->x &&
            pompom_beacon_push(j->b, j->w->v[i].p, j->w->v[i].len) == POMPOM_BEACON_SLOT_FULL)
            j->full = 1;
    return NULL;
}

static int test_threads(void) {
    pompom_chain_t *s, *r;
    static wire_t w;
    if (!fresh_pair(&s, &r)) return 0;
    w.n = 0;
    pompom_chain_seal(s, big, POMPOM_SET_MAX_MSG, capture, &w);
    pompom_beacon_t *b[NB];
    open_beacons(r, b);
    pthread_t t[NB];
    job_t j[NB];
    for (unsigned i = 0; i < NB; i++) {
        j[i] = (job_t){ b[i], &w, i, 0 };
        pthread_create(&t[i], NULL, beacon_thread, &j[i]);
    }
    int ok = 1, last = 0;
    uint8_t rec[POMPOM_SET_MAX_PACKET];
    for (unsigned i = 0; i < NB; i++) { pthread_join(t[i], NULL); ok &= j[i].full; }
    for (unsigned i = 0; i < NB; i++) {
        size_t n;
        while ((n = pompom_beacon_report(b[i], rec)) != 0) {
            last = pompom_chain_push(r, i, rec, n);
            ok &= last != POMPOM_CHAIN_REJECTED;
        }
    }
    ok &= last == POMPOM_CHAIN_COMPLETE && receive_ok(s, r, big, POMPOM_SET_MAX_MSG);
    close_beacons(b);
    pompom_chain_close(s); pompom_chain_close(r);
    return ok;
}

int main(void) {
    snprintf(dir, sizeof(dir), "%s/pompom-chain-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    if (!mkdtemp(dir)) return 1;
    snprintf(sp, sizeof(sp), "%s/send", dir);
    snprintf(rp, sizeof(rp), "%s/recv", dir);
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 31 + (i >> 9));
    struct { const char *name; int (*fn)(void); } t[] = {
        { "roundtrip, 0 B to 64 KB",           test_roundtrip_sizes },
        { "all 720 arrival orders",            test_every_order },
        { "missing/altered/forged/replayed",   test_missing_altered },
        { "collapse, resend, redelivery, ack", test_collapse },
        { "non-converging set: burned, logged", test_no_convergence },
        { "two sets race: one commits",        test_race },
        { "killed at every commit step",       test_crash },
        { "attempt log and state file tamper", test_log_and_storage },
        { "beacons on threads",                test_threads },
    };
    int n = (int)(sizeof(t) / sizeof(t[0])), pass = 0;
    for (int i = 0; i < n; i++) {
        int ok = t[i].fn();
        printf("  [%s] %s\n", ok ? "PASS" : "FAIL", t[i].name);
        fflush(stdout);
        pass += ok;
    }
    wipe_files();
    rmdir(dir);
    printf("  %d/%d passed\n", pass, n);
    return pass != n;
}
