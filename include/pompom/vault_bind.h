#ifndef POMPOM_VAULT_BIND_H
#define POMPOM_VAULT_BIND_H

#include "pompom/vault.h"
#include "pompom/net.h"
#include "pompom/chain.h"

/* ================================================================
 * Keying a session host or a chain from a vault entry
 *
 * Closes part of the "hidden position-based registry... not
 * integrated with chains or sessions" gap (POMPOM-V2.md section 13):
 * the 32-byte key for a long-lived host or chain comes from one
 * pompom_vault_score() instead of a bare caller-held buffer.
 *
 * This is deliberately narrower than "wrap every chain/net.h entry
 * point": the vault mutates the entry's secret on EVERY score, pass
 * or fail ("the entry's secret has already mutated... later values
 * differ" — vault.h). Two independent score() calls on one entry
 * never return the same value. That rules out any *_from_vault
 * wrapper for a call that needs to reproduce an EARLIER score's exact
 * key — which is exactly what a client's connect or a chain's reopen
 * needs (pompom_client_connect_key must get the same bytes the host
 * bound with; pompom_chain_open must get the same bytes the file was
 * created under). Only the *creating* call — score once, use the
 * result immediately, then keep the resulting live handle
 * (pompom_host_t*, pompom_chain_t*) for as long as that resource
 * exists — fits the vault's one-reader model. Reconnecting a second
 * client, or reopening a chain after a restart, needs that same raw
 * key delivered through some other channel; the vault does not and
 * cannot do that by design (same reasoning cutecontainer's
 * cc_cascade_plot_from_vault already documents: plot once, keep the
 * resulting cc_cascade_key alive, never "re-plot" to get the same key
 * back — ../cutecontainer/docs/CUTECONTAINER-HARDENING.md section 3a).
 * ================================================================ */

/* As pompom_host_create_key, keyed from one vault score. Keep the
 * returned host alive for as long as it needs to be reachable — a
 * second call here, even with the correctly-rotated next_token, binds
 * a DIFFERENT key and will not be reachable by clients holding the
 * first key. */
pompom_host_t *pompom_host_create_from_vault(pompom_vault_t *vault,
                                             const char *code, const uint8_t token[32],
                                             uint8_t next_token[32], uint16_t port);

/* As pompom_chain_create, keyed from one vault score. Same caveat:
 * keep the resulting chain open, or persist the scored key yourself
 * through a channel the vault isn't part of, before closing it —
 * pompom_chain_open needs the exact same key bytes back, which no
 * later score of this entry will ever produce again. */
pompom_chain_t *pompom_chain_create_from_vault(pompom_vault_t *vault,
                                               const char *code, const uint8_t token[32],
                                               uint8_t next_token[32],
                                               const char *path, int role,
                                               const uint8_t id[POMPOM_CHAIN_ID], unsigned beacons);

#endif
