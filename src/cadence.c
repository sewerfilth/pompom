#include "pompom/cadence.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"
#include "ptime.h"

void pompom_cadence_mark_now(pompom_cadence_mark_t *out) {
    out->ms = pp_now_ms();
}

static void cadence_mac(const pompom_keycard_direction_t *direction, uint64_t delta_ms,
                        uint8_t out[32]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom cadence sidecar";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, direction->value, POMPOM_KEYCARD_VALUE_LEN);
    pompom_shake256_absorb(&ctx, direction->id, POMPOM_KEYCARD_ID_LEN);
    uint8_t d[8];
    for (int i = 0; i < 8; i++) d[i] = (uint8_t)(delta_ms >> (8 * i));
    pompom_shake256_absorb(&ctx, d, sizeof(d));
    pompom_shake256_squeeze(&ctx, out, 32);
    pompom_wipe(&ctx, sizeof(ctx));
}

int pompom_cadence_sign(const pompom_keycard_direction_t *direction,
                        const pompom_cadence_mark_t *start,
                        const pompom_cadence_mark_t *end,
                        pompom_cadence_signature_t *out) {
    if (!direction || !start || !end || !out) return -1;
    if (end->ms < start->ms) return -1;

    out->delta_ms = end->ms - start->ms;
    cadence_mac(direction, out->delta_ms, out->tag);
    return 0;
}

int pompom_cadence_verify(const pompom_keycard_direction_t *direction,
                          const pompom_cadence_signature_t *sig,
                          uint64_t expected_ms, uint64_t tremor_ms) {
    if (!direction || !sig) return -1;

    uint64_t lo = expected_ms > tremor_ms ? expected_ms - tremor_ms : 0;
    uint64_t hi = expected_ms + tremor_ms;
    if (sig->delta_ms < lo || sig->delta_ms > hi) return -1;

    uint8_t want[32];
    cadence_mac(direction, sig->delta_ms, want);
    int ok = pompom_ct_eq(want, sig->tag, 32);
    pompom_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}
