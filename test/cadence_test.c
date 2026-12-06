#include "pompom/cadence.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static void fill_id(uint8_t *buf, uint8_t seed) {
    for (int i = 0; i < POMPOM_KEYCARD_ID_LEN; i++) buf[i] = (uint8_t)(seed * 7 + i);
}
static void fill_value(uint8_t *buf, uint8_t seed) {
    for (int i = 0; i < POMPOM_KEYCARD_VALUE_LEN; i++) buf[i] = (uint8_t)(seed * 11 + i);
}

int main(void) {
    pompom_keycard_direction_t alice, bob;
    fill_id(alice.id, 1); fill_value(alice.value, 1);
    fill_id(bob.id, 2);   fill_value(bob.value, 2);

    pompom_cadence_mark_t start = { .ms = 1000 };
    pompom_cadence_mark_t end   = { .ms = 1100 };

    pompom_cadence_signature_t sig;
    CHECK("sign succeeds", pompom_cadence_sign(&alice, &start, &end, &sig) == 0);
    CHECK("delta measured correctly", sig.delta_ms == 100);

    CHECK("rejects end before start",
          pompom_cadence_sign(&alice, &end, &start, &sig) != 0);

    pompom_cadence_sign(&alice, &start, &end, &sig);
    CHECK("verifies inside the tremor window", pompom_cadence_verify(&alice, &sig, 100, 10) == 0);
    CHECK("verifies at the exact expected duration with zero tremor",
          pompom_cadence_verify(&alice, &sig, 100, 0) == 0);
    CHECK("verifies at the window's edge", pompom_cadence_verify(&alice, &sig, 95, 5) == 0);
    CHECK("rejects just outside the window", pompom_cadence_verify(&alice, &sig, 80, 10) != 0);
    CHECK("rejects far outside the window", pompom_cadence_verify(&alice, &sig, 500, 10) != 0);

    CHECK("rejects the wrong direction's signature", pompom_cadence_verify(&bob, &sig, 100, 10) != 0);

    pompom_cadence_signature_t tampered = sig;
    tampered.delta_ms += 1;
    CHECK("a hand-edited delta fails even inside the nominal window",
          pompom_cadence_verify(&alice, &tampered, 101, 10) != 0);

    pompom_cadence_signature_t tampered_tag = sig;
    tampered_tag.tag[0] ^= 0xFF;
    CHECK("a tampered tag fails", pompom_cadence_verify(&alice, &tampered_tag, 100, 10) != 0);

    pompom_cadence_mark_t s2 = { .ms = 1000 };
    pompom_cadence_mark_t e2 = { .ms = 1000 };
    pompom_cadence_signature_t zero_sig;
    pompom_cadence_sign(&alice, &s2, &e2, &zero_sig);
    CHECK("a zero-length interval is a valid (if edge-case) cadence", zero_sig.delta_ms == 0);
    CHECK("zero delta verifies against an expected zero duration",
          pompom_cadence_verify(&alice, &zero_sig, 0, 0) == 0);

    pompom_cadence_signature_t huge_tremor_sig = sig;
    CHECK("a tremor window wider than expected_ms still saturates at zero, not underflow",
          pompom_cadence_verify(&alice, &huge_tremor_sig, 1, 1000000) == 0);

    pompom_cadence_mark_t m1, m2;
    pompom_cadence_mark_now(&m1);
    pompom_cadence_mark_now(&m2);
    CHECK("two live marks taken back to back don't go backwards", m2.ms >= m1.ms);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
