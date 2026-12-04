#ifndef POMPOM_LARGEFILE_H
#define POMPOM_LARGEFILE_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/chain.h"

/* ================================================================
 * Largefile — a file of any size over one chain
 *
 * A chain seals at most POMPOM_SET_MAX_MSG (64 KiB) per set, one set at a
 * time: the next seal is BUSY until the receiver's ack arrives. This splits
 * a larger buffer into an ordered run of sets and drives that one set at a
 * time, the same way the caller already drives a chain.
 *
 * Compression is pluggable and optional (NULL = none): give it a codec and
 * the whole buffer is passed through once, before splitting, with whatever
 * you wire in. pompom does not ship one — it has no sibling dependency, by
 * design (CLAUDE.md) — but LSC's spearpack/rANS wrapper or any other codec
 * fits this shape; see docs/POMPOM-V2.md.
 *
 * Not thread-safe. One sender, one receiver, same as the chain underneath.
 * ================================================================ */

#define POMPOM_LARGEFILE_OK        0
#define POMPOM_LARGEFILE_DONE      1   /* every piece sealed+acked, or received+assembled */
#define POMPOM_LARGEFILE_BUSY   (-2)   /* previous piece not yet acked; ack it first */
#define POMPOM_LARGEFILE_REJECTED (-1) /* bad argument, codec failure, or out of order */
#define POMPOM_LARGEFILE_IO     (-4)

typedef struct {
    /* `bound` sizes the output buffer and is called both ways: once on the
     * original length before compress, and once on the received
     * (compressed) length before decompress, since this layer never learns
     * the original length on the wire. It must be a safe cap either way —
     * for a codec that can expand under decompress (as a run-length one
     * can), that is the binding case, not the compress one. compress may be
     * lossy: decompress must then recover something the caller's format
     * tolerates — this layer only moves bytes, it does not know what they
     * mean. */
    size_t (*bound)(size_t len, void *ctx);
    size_t (*compress)(const uint8_t *in, size_t len, uint8_t *out, size_t cap, void *ctx);
    int    (*decompress)(const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                         size_t *out_len, void *ctx);
    void *ctx;
} pompom_largefile_codec_t;

typedef struct pompom_largefile_tx pompom_largefile_tx_t;
typedef struct pompom_largefile_rx pompom_largefile_rx_t;

/* Compresses (if given a codec) and holds the whole buffer; does not copy
 * further until send_step. NULL on a codec failure or an allocation failure. */
pompom_largefile_tx_t *pompom_largefile_send_begin(const uint8_t *data, size_t len,
                                                   const pompom_largefile_codec_t *codec);
void pompom_largefile_send_free(pompom_largefile_tx_t *tx);

/* Seal and emit the next piece on c. DONE once every piece has been both
 * sealed and acked (call send_acked after each pompom_chain_ack). BUSY if
 * the chain's last set is still unacked. */
int pompom_largefile_send_step(pompom_largefile_tx_t *tx, pompom_chain_t *c,
                               pompom_chain_emit_fn emit, void *ctx);
/* Tell the sender its last piece was acked, so send_step can seal the next. */
int pompom_largefile_send_acked(pompom_largefile_tx_t *tx);
/* Pieces total and sealed-and-acked so far. */
void pompom_largefile_send_progress(const pompom_largefile_tx_t *tx, unsigned *total, unsigned *done);

pompom_largefile_rx_t *pompom_largefile_recv_begin(const pompom_largefile_codec_t *codec);
void pompom_largefile_recv_free(pompom_largefile_rx_t *rx);
/* Feed one message as pompom_chain_message returned it, right after compile()
 * commits it (and before consumed()). REJECTED if it is not the next piece
 * in order or does not parse; the chain's own ordering makes that a sign of
 * something wrong upstream, not something to retry. DONE once the final
 * piece lands: pompom_largefile_recv_result then holds the whole file. */
int pompom_largefile_recv_piece(pompom_largefile_rx_t *rx, const void *msg, size_t len);
/* Valid once recv_piece returned DONE. The buffer is owned by rx; it is
 * freed by pompom_largefile_recv_free. */
int pompom_largefile_recv_result(const pompom_largefile_rx_t *rx, const uint8_t **out, size_t *out_len);

#endif
