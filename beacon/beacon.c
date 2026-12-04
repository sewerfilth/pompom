#include "pompom/beacon.h"
#include "pompom/blake3.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint16_t len;                /* 0 = empty */
    uint8_t  verified, reported;
    uint8_t  pkt[POMPOM_SET_MAX_PACKET];
} slot_t;

typedef struct {
    uint8_t  used, have_manifest;
    uint8_t  set_id[POMPOM_SET_ID];
    uint8_t  root[32];
    uint16_t count;
    uint32_t total_len;
    uint64_t age;
    slot_t   manifest;
    slot_t   chunk[POMPOM_SET_MAX_CHUNKS];
} held_t;

struct pompom_beacon {
    pompom_beacon_assignment_t a;
    uint64_t generation, clock;
    held_t   set[POMPOM_BEACON_SETS];
};

pompom_beacon_t *pompom_beacon_open(const pompom_beacon_assignment_t *a) {
    if (!a || !a->count || a->count > POMPOM_SET_MAX_BEACONS || a->index >= a->count)
        return NULL;
    pompom_beacon_t *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->a = *a;
    for (int i = 0; i < 8; i++) b->generation = b->generation << 8 | a->generation[i];
    return b;
}

void pompom_beacon_close(pompom_beacon_t *b) {
    if (!b) return;
    pompom_wipe(b, sizeof(*b));
    free(b);
}

static held_t *find(pompom_beacon_t *b, const uint8_t id[POMPOM_SET_ID]) {
    for (int i = 0; i < POMPOM_BEACON_SETS; i++)
        if (b->set[i].used && memcmp(b->set[i].set_id, id, POMPOM_SET_ID) == 0)
            return &b->set[i];
    return NULL;
}

/* A free place, else the oldest set that never got a manifest, else the oldest. */
static held_t *claim(pompom_beacon_t *b, const uint8_t id[POMPOM_SET_ID]) {
    held_t *v = NULL;
    for (int i = 0; i < POMPOM_BEACON_SETS; i++) {
        held_t *s = &b->set[i];
        if (!s->used) { v = s; break; }
        if (!v || s->have_manifest < v->have_manifest ||
            (s->have_manifest == v->have_manifest && s->age < v->age)) v = s;
    }
    pompom_wipe(v, sizeof(*v));
    v->used = 1;
    v->age = ++b->clock;
    memcpy(v->set_id, id, POMPOM_SET_ID);
    return v;
}

static size_t chunk_len(const held_t *s, unsigned i) {
    return i + 1u < s->count ? POMPOM_SET_CHUNK : s->total_len - POMPOM_SET_CHUNK * (size_t)i;
}

static int chunk_ok(const held_t *s, const pompom_setpkt_t *p) {
    return p->index < s->count && p->len == chunk_len(s, p->index) &&
           pompom_set_path_ok(s->set_id, s->count, p->index, p->data, p->len,
                              p->path, p->path_len, s->root);
}

static int slot_full(const pompom_beacon_t *b, const held_t *s) {
    if (!s->have_manifest) return 0;
    for (unsigned i = b->a.index; i < s->count; i += b->a.count)
        if (!s->chunk[i].verified) return 0;
    return 1;
}

int pompom_beacon_push(pompom_beacon_t *b, const uint8_t *pkt, size_t len) {
    pompom_setpkt_t p;
    if (!b || pompom_setpkt_read(&p, b->a.key, pkt, len) != 0 ||
        p.generation != b->generation || p.beacon != b->a.index || p.beacons != b->a.count)
        return POMPOM_BEACON_REJECTED;

    held_t *s = find(b, p.set_id);
    if (!s) s = claim(b, p.set_id);

    if (p.kind == POMPOM_SET_MANIFEST) {
        if (!s->have_manifest) {
            s->have_manifest = 1;
            s->count = p.count; s->total_len = p.total_len;
            memcpy(s->root, p.root, 32);
            memcpy(s->manifest.pkt, pkt, len);
            s->manifest.len = (uint16_t)len;
            s->manifest.verified = 1;
            /* chunks that beat the manifest can be checked now */
            for (unsigned i = 0; i < POMPOM_SET_MAX_CHUNKS; i++) {
                slot_t *c = &s->chunk[i];
                pompom_setpkt_t q;
                if (!c->len) continue;
                if (pompom_setpkt_read(&q, b->a.key, c->pkt, c->len) == 0 && chunk_ok(s, &q))
                    c->verified = 1;
                else
                    c->len = 0;
            }
        }
    } else {
        slot_t *c = &s->chunk[p.index];
        if (!c->len) {                           /* first genuine copy wins */
            if (s->have_manifest && !chunk_ok(s, &p)) return POMPOM_BEACON_REJECTED;
            memcpy(c->pkt, pkt, len);
            c->len = (uint16_t)len;
            c->verified = s->have_manifest;
        }
    }
    return slot_full(b, s) ? POMPOM_BEACON_SLOT_FULL : POMPOM_BEACON_HELD;
}

static size_t emit(slot_t *c, uint8_t *out) {
    memcpy(out, c->pkt, c->len);
    c->reported = 1;
    return c->len;
}

size_t pompom_beacon_report(pompom_beacon_t *b, uint8_t out[POMPOM_SET_MAX_PACKET]) {
    for (int n = 0; n < POMPOM_BEACON_SETS; n++) {
        held_t *s = &b->set[n];
        if (!s->used || !s->have_manifest) continue;
        if (!s->manifest.reported) return emit(&s->manifest, out);
        for (unsigned i = 0; i < POMPOM_SET_MAX_CHUNKS; i++)
            if (s->chunk[i].verified && !s->chunk[i].reported) return emit(&s->chunk[i], out);
    }
    return 0;
}

void pompom_beacon_burn(pompom_beacon_t *b, const uint8_t set_id[POMPOM_SET_ID]) {
    held_t *s = find(b, set_id);
    if (s) pompom_wipe(s, sizeof(*s));
}
