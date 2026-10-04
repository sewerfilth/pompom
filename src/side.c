#include "pompom/side.h"

#include <string.h>

/*
 * The asm in asm/arm/side_core.S and asm/x86_64/side_core.asm hard-codes these
 * offsets. Fail the build rather than silently desync.
 */
_Static_assert(offsetof(pompom_state_t, front) == 0,  "state.front offset");
_Static_assert(offsetof(pompom_state_t, lane)  == 1,  "state.lane offset");
_Static_assert(offsetof(pompom_state_t, t)     == 12, "state.t offset");
_Static_assert(offsetof(pompom_state_t, seed)  == 16, "state.seed offset");
_Static_assert(offsetof(pompom_replay_t, top)  == 0,  "replay.top offset");
_Static_assert(offsetof(pompom_replay_t, bits) == 8,  "replay.bits offset");

/* ---- C references ---- */

void pompom_side_init_ref(pompom_state_t *st,
                          const uint8_t key[POMPOM_CIPHER_LANES],
                          const uint8_t base[4], uint32_t seq) {
    uint8_t nonce[4];
    for (int i = 0; i < 4; i++)
        nonce[i] = base[i] ^ (uint8_t)(seq >> (24 - 8 * i));
    pompom_init(st, key, nonce);
}

int pompom_replay_check_ref(const pompom_replay_t *w, uint32_t seq) {
    if (seq == 0) return 0;
    if (seq > w->top) return 1;
    uint32_t d = w->top - seq;
    if (d >= POMPOM_REPLAY_WINDOW) return 0;
    return !((w->bits >> d) & 1);
}

void pompom_replay_commit_ref(pompom_replay_t *w, uint32_t seq) {
    if (seq > w->top) {
        uint32_t shift = seq - w->top;
        w->bits = shift >= POMPOM_REPLAY_WINDOW ? 0 : w->bits << shift;
        w->bits |= 1;
        w->top = seq;
    } else {
        uint32_t d = w->top - seq;
        if (d < POMPOM_REPLAY_WINDOW)
            w->bits |= (uint64_t)1 << d;
    }
}

_Static_assert(offsetof(pompom_sack_t, top)   == 0,  "sack.top offset");
_Static_assert(offsetof(pompom_sack_t, acked) == 8,  "sack.acked offset");
_Static_assert(offsetof(pompom_sack_t, lost)  == 16, "sack.lost offset");

int pompom_sack_merge_ref(pompom_sack_t *s, uint32_t rtop, uint64_t rbits,
                          uint64_t *newly_acked, uint64_t *newly_lost) {
    if (rtop < s->top) return -1;
    uint32_t sh = rtop - s->top;
    if (sh >= 64) { s->acked = 0; s->lost = 0; }
    else          { s->acked <<= sh; s->lost <<= sh; }
    s->top = rtop;

    /* bit i ↔ seq rtop - i, which exists only for i < rtop */
    uint64_t valid = rtop >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << rtop) - 1);
    uint64_t na = rbits & ~s->acked & valid;
    s->acked |= na;
    uint64_t nl = ~s->acked & ~s->lost & valid & ~(((uint64_t)1 << POMPOM_SACK_REORDER) - 1);
    s->lost |= nl;

    *newly_acked = na;
    *newly_lost  = nl;
    return 0;
}

/* ---- Dispatch: asm where it exists (x86_64 -- SysV, or Win64 through the entry
 * thunks of asm/x86_64/x64_abi.inc -- and arm64), else the reference ---- */

#if defined(__aarch64__) || defined(__x86_64__) || defined(_M_X64)
/* asm/arm/side_core.S, asm/x86_64/side_core.asm provide pompom_side_init,
 * pompom_replay_*, pompom_sack_merge. */
#else
int pompom_sack_merge(pompom_sack_t *s, uint32_t rtop, uint64_t rbits,
                      uint64_t *newly_acked, uint64_t *newly_lost) {
    return pompom_sack_merge_ref(s, rtop, rbits, newly_acked, newly_lost);
}
void pompom_side_init(pompom_state_t *st,
                      const uint8_t key[POMPOM_CIPHER_LANES],
                      const uint8_t base[4], uint32_t seq) {
    pompom_side_init_ref(st, key, base, seq);
}
int pompom_replay_check(const pompom_replay_t *w, uint32_t seq) {
    return pompom_replay_check_ref(w, seq);
}
void pompom_replay_commit(pompom_replay_t *w, uint32_t seq) {
    pompom_replay_commit_ref(w, seq);
}
#endif

void pompom_side_derive(const uint8_t key[POMPOM_CIPHER_LANES],
                        const uint8_t nonce[4], uint32_t label,
                        uint8_t side_key[POMPOM_CIPHER_LANES],
                        uint8_t side_base[4]) {
    pompom_state_t st;
    uint8_t ks[POMPOM_BLOCK_SIZE];
    pompom_side_init(&st, key, nonce, label);
    pompom_blockN(&st, ks, 1);
    memcpy(side_key, ks, POMPOM_CIPHER_LANES);
    memcpy(side_base, ks + POMPOM_CIPHER_LANES, 4);
    memset(&st, 0, sizeof(st));
    memset(ks, 0, sizeof(ks));
}
