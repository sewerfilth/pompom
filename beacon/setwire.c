#include "pompom/setwire.h"
#include "pompom/blake3.h"

#include <string.h>

static void put(uint8_t *p, uint64_t v, int n) {
    while (n--) { p[n] = (uint8_t)v; v >>= 8; }
}

static uint64_t get(const uint8_t *p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v = v << 8 | p[i];
    return v;
}

int pompom_ct_eq_ref(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b;
    volatile uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

#if !(defined(__aarch64__) || defined(__x86_64__) || defined(_M_X64))
/* asm/arm/ct_eq.S, asm/x86_64/ct_eq.asm provide pompom_ct_eq on those arches. */
int pompom_ct_eq(const void *a, const void *b, size_t n) {
    return pompom_ct_eq_ref(a, b, n);
}
#endif

/* Where the tag sits in a packet of `len` bytes. */
static size_t tag_offset(const uint8_t key[32], size_t len) {
    uint8_t m[12] = "tagpos", r[4];
    put(m + 8, len, 4);
    pompom_b3_keyed(key, m, sizeof(m), 0, r, sizeof(r));
    return (size_t)(get(r, 4) % (len - POMPOM_SET_TAG + 1));
}

size_t pompom_setpkt_write(const pompom_setpkt_t *p, const uint8_t key[32],
                           uint8_t out[POMPOM_SET_MAX_PACKET]) {
    uint8_t body[POMPOM_SET_MAX_PACKET];
    size_t n = POMPOM_SET_COMMON;
    body[0] = p->kind; body[1] = p->beacon; body[2] = p->beacons; body[3] = 0;
    put(body + 4, p->generation, 8);
    memcpy(body + 12, p->set_id, POMPOM_SET_ID);
    if (p->kind == POMPOM_SET_MANIFEST) {
        put(body + n, p->count, 2); put(body + n + 2, p->total_len, 4);
        memcpy(body + n + 6, p->root, 32);
        memcpy(body + n + 38, p->sealed, POMPOM_SET_SEALED);
        n = POMPOM_SET_MANIFEST_BODY;
    } else if (p->kind == POMPOM_SET_CHUNKPKT) {
        if (p->len > POMPOM_SET_CHUNK || p->path_len > POMPOM_SET_MAX_DEPTH) return 0;
        put(body + n, p->index, 2); put(body + n + 2, p->len, 2);
        body[n + 4] = p->path_len;
        n = POMPOM_SET_CHUNK_HDR;
        memcpy(body + n, p->path, 32u * p->path_len); n += 32u * p->path_len;
        memcpy(body + n, p->data, p->len);            n += p->len;
    } else {
        return 0;
    }
    uint8_t tag[POMPOM_SET_TAG];
    pompom_b3_keyed(key, body, n, 0, tag, sizeof(tag));
    size_t total = n + POMPOM_SET_TAG, at = tag_offset(key, total);
    memcpy(out, body, at);
    memcpy(out + at, tag, POMPOM_SET_TAG);
    memcpy(out + at + POMPOM_SET_TAG, body + at, n - at);
    return total;
}

int pompom_setpkt_read(pompom_setpkt_t *p, const uint8_t key[32],
                       const uint8_t *pkt, size_t len) {
    uint8_t body[POMPOM_SET_MAX_PACKET], tag[POMPOM_SET_TAG];
    if (len < POMPOM_SET_CHUNK_HDR + POMPOM_SET_TAG || len > POMPOM_SET_MAX_PACKET) return -1;
    size_t n = len - POMPOM_SET_TAG, at = tag_offset(key, len);
    memcpy(body, pkt, at);
    memcpy(body + at, pkt + at + POMPOM_SET_TAG, n - at);
    pompom_b3_keyed(key, body, n, 0, tag, sizeof(tag));
    if (!pompom_ct_eq(tag, pkt + at, POMPOM_SET_TAG)) return -1;

    memset(p, 0, sizeof(*p));
    p->kind = body[0]; p->beacon = body[1]; p->beacons = body[2];
    p->generation = get(body + 4, 8);
    memcpy(p->set_id, body + 12, POMPOM_SET_ID);
    if (body[3] || !p->beacons || p->beacons > POMPOM_SET_MAX_BEACONS ||
        p->beacon >= p->beacons) return -1;
    const uint8_t *q = body + POMPOM_SET_COMMON;
    if (p->kind == POMPOM_SET_MANIFEST) {
        if (n != POMPOM_SET_MANIFEST_BODY) return -1;
        p->count = (uint16_t)get(q, 2); p->total_len = (uint32_t)get(q + 2, 4);
        memcpy(p->root, q + 6, 32);
        memcpy(p->sealed, q + 38, POMPOM_SET_SEALED);
        /* count and length must agree: all chunks full but the last */
        unsigned want = p->total_len ? (p->total_len + POMPOM_SET_CHUNK - 1) / POMPOM_SET_CHUNK : 1;
        return p->total_len <= POMPOM_SET_MAX_MSG && p->count == want ? 0 : -1;
    }
    if (p->kind != POMPOM_SET_CHUNKPKT) return -1;
    p->index = (uint16_t)get(q, 2); p->len = (uint16_t)get(q + 2, 2);
    p->path_len = q[4];
    if (p->index >= POMPOM_SET_MAX_CHUNKS || p->index % p->beacons != p->beacon ||
        p->len > POMPOM_SET_CHUNK || p->path_len > POMPOM_SET_MAX_DEPTH ||
        n != POMPOM_SET_CHUNK_HDR + 32u * p->path_len + p->len) return -1;
    memcpy(p->path, body + POMPOM_SET_CHUNK_HDR, 32u * p->path_len);
    memcpy(p->data, body + POMPOM_SET_CHUNK_HDR + 32u * p->path_len, p->len);
    return 0;
}

void pompom_set_leaf(const uint8_t set_id[POMPOM_SET_ID], uint16_t index,
                     const uint8_t *data, size_t len, uint8_t out[32]) {
    uint8_t m[POMPOM_SET_ID + 2 + POMPOM_SET_CHUNK];
    memcpy(m, set_id, POMPOM_SET_ID);
    put(m + POMPOM_SET_ID, index, 2);
    if (len) memcpy(m + POMPOM_SET_ID + 2, data, len);
    pompom_b3_derive("pompom 2 set leaf", m, POMPOM_SET_ID + 2 + len, out, 32);
}

void pompom_set_node(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint8_t m[64];
    memcpy(m, a, 32); memcpy(m + 32, b, 32);
    pompom_b3_derive("pompom 2 set node", m, sizeof(m), out, 32);
}

int pompom_set_depth(unsigned count) {
    int d = 0;
    while ((1u << d) < count) d++;
    return d;
}

int pompom_set_path_ok(const uint8_t set_id[POMPOM_SET_ID], unsigned count, unsigned index,
                       const uint8_t *data, size_t len,
                       const uint8_t *path, unsigned path_len, const uint8_t root[32]) {
    uint8_t h[32];
    if (index >= count || path_len != (unsigned)pompom_set_depth(count)) return 0;
    pompom_set_leaf(set_id, (uint16_t)index, data, len, h);
    for (unsigned d = 0; d < path_len; d++, index >>= 1) {
        if (index & 1) pompom_set_node(path + 32 * d, h, h);
        else           pompom_set_node(h, path + 32 * d, h);
    }
    return pompom_ct_eq(h, root, 32);
}
