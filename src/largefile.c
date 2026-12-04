#include "pompom/largefile.h"
#include "pompom/blake3.h"

#include <stdlib.h>
#include <string.h>

/* Piece header, inside the plaintext message a chain seals/delivers:
 * magic:4 | total:4 | index:4 | whole_len:8 | piece_len:4  (big-endian) */
#define HDR 24
#define PIECE_MAX (POMPOM_SET_MAX_MSG - HDR)

static void put32(uint8_t *p, uint32_t v) { p[0]=(uint8_t)(v>>24); p[1]=(uint8_t)(v>>16); p[2]=(uint8_t)(v>>8); p[3]=(uint8_t)v; }
static void put64(uint8_t *p, uint64_t v) { for (int i=0;i<8;i++) p[i]=(uint8_t)(v>>(56-8*i)); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3]; }
static uint64_t get64(const uint8_t *p) { uint64_t v=0; for (int i=0;i<8;i++) v=v<<8|p[i]; return v; }

struct pompom_largefile_tx {
    uint8_t *buf;          /* compressed (or raw) whole file */
    size_t   len;
    unsigned total, sent, acked;
};

pompom_largefile_tx_t *pompom_largefile_send_begin(const uint8_t *data, size_t len,
                                                   const pompom_largefile_codec_t *codec) {
    if (!data && len) return NULL;
    pompom_largefile_tx_t *tx = calloc(1, sizeof(*tx));
    if (!tx) return NULL;
    if (codec) {
        size_t cap = codec->bound(len, codec->ctx);
        tx->buf = malloc(cap ? cap : 1);
        if (!tx->buf) { free(tx); return NULL; }
        size_t n = codec->compress(data, len, tx->buf, cap, codec->ctx);
        if (!n && len) { free(tx->buf); free(tx); return NULL; }
        tx->len = n;
    } else {
        tx->buf = malloc(len ? len : 1);
        if (!tx->buf) { free(tx); return NULL; }
        if (len) memcpy(tx->buf, data, len);
        tx->len = len;
    }
    tx->total = tx->len ? (unsigned)((tx->len + PIECE_MAX - 1) / PIECE_MAX) : 1;
    return tx;    /* sent == acked == 0: nothing sealed yet, so send_step is not BUSY */
}

void pompom_largefile_send_free(pompom_largefile_tx_t *tx) {
    if (!tx) return;
    free(tx->buf);
    free(tx);
}

void pompom_largefile_send_progress(const pompom_largefile_tx_t *tx, unsigned *total, unsigned *done) {
    if (total) *total = tx ? tx->total : 0;
    if (done) *done = tx ? tx->acked : 0;
}

int pompom_largefile_send_acked(pompom_largefile_tx_t *tx) {
    if (!tx || tx->acked >= tx->sent) return POMPOM_LARGEFILE_REJECTED;
    tx->acked++;
    return tx->acked == tx->total ? POMPOM_LARGEFILE_DONE : POMPOM_LARGEFILE_OK;
}

int pompom_largefile_send_step(pompom_largefile_tx_t *tx, pompom_chain_t *c,
                               pompom_chain_emit_fn emit, void *ctx) {
    if (!tx || !c || !emit) return POMPOM_LARGEFILE_REJECTED;
    if (tx->sent == tx->total) return POMPOM_LARGEFILE_DONE;
    if (tx->sent != tx->acked) return POMPOM_LARGEFILE_BUSY;   /* previous piece still unacked */

    size_t off = (size_t)tx->sent * PIECE_MAX;
    size_t n = tx->sent + 1 < tx->total ? PIECE_MAX : tx->len - off;
    uint8_t msg[HDR + PIECE_MAX];
    memcpy(msg, "PLF1", 4);
    put32(msg + 4, tx->total);
    put32(msg + 8, tx->sent);
    put64(msg + 12, (uint64_t)tx->len);
    put32(msg + 20, (uint32_t)n);
    if (n) memcpy(msg + HDR, tx->buf + off, n);

    int rc = pompom_chain_seal(c, msg, HDR + n, emit, ctx);
    pompom_wipe(msg, sizeof(msg));
    if (rc == POMPOM_CHAIN_OK) { tx->sent++; return POMPOM_LARGEFILE_OK; }
    if (rc == POMPOM_CHAIN_BUSY) return POMPOM_LARGEFILE_BUSY;
    return POMPOM_LARGEFILE_REJECTED;
}

struct pompom_largefile_rx {
    uint8_t *buf;          /* compressed (or raw) whole file, as pieces arrive */
    uint8_t *plain;        /* decompressed result, filled once DONE */
    size_t   len, whole_len, plain_len;
    unsigned total, have;
    int      done;
    const pompom_largefile_codec_t *codec;
};

pompom_largefile_rx_t *pompom_largefile_recv_begin(const pompom_largefile_codec_t *codec) {
    pompom_largefile_rx_t *rx = calloc(1, sizeof(*rx));
    if (rx) rx->codec = codec;
    return rx;
}

void pompom_largefile_recv_free(pompom_largefile_rx_t *rx) {
    if (!rx) return;
    free(rx->buf);
    free(rx->plain);
    free(rx);
}

int pompom_largefile_recv_piece(pompom_largefile_rx_t *rx, const void *msg, size_t len) {
    if (!rx || rx->done || !msg || len < HDR || memcmp(msg, "PLF1", 4) != 0)
        return POMPOM_LARGEFILE_REJECTED;
    const uint8_t *m = msg;
    unsigned total = get32(m + 4), index = get32(m + 8);
    uint64_t whole_len = get64(m + 12);
    uint32_t piece_len = get32(m + 20);
    if (!total || index != rx->have || len != HDR + (size_t)piece_len ||
        (rx->have && (total != rx->total || whole_len != rx->whole_len)))
        return POMPOM_LARGEFILE_REJECTED;

    if (!rx->have) {
        if (whole_len > (uint64_t)total * PIECE_MAX) return POMPOM_LARGEFILE_REJECTED;
        rx->buf = malloc(whole_len ? whole_len : 1);
        if (!rx->buf) return POMPOM_LARGEFILE_IO;
        rx->total = total;
        rx->whole_len = whole_len;
    }
    size_t off = (size_t)index * PIECE_MAX;
    if (off + piece_len > rx->whole_len || off + piece_len < off) return POMPOM_LARGEFILE_REJECTED;
    if (piece_len) memcpy(rx->buf + off, m + HDR, piece_len);
    rx->have++;
    rx->len = off + piece_len;
    if (rx->have < rx->total) return POMPOM_LARGEFILE_OK;

    if (!rx->codec) {
        rx->plain = rx->buf; rx->plain_len = rx->len; rx->buf = NULL;
    } else {
        size_t cap = rx->codec->bound(rx->len, rx->codec->ctx) + 1;
        rx->plain = malloc(cap);
        if (!rx->plain || rx->codec->decompress(rx->buf, rx->len, rx->plain, cap,
                                                &rx->plain_len, rx->codec->ctx) != 0)
            return POMPOM_LARGEFILE_REJECTED;
    }
    rx->done = 1;
    return POMPOM_LARGEFILE_DONE;
}

int pompom_largefile_recv_result(const pompom_largefile_rx_t *rx, const uint8_t **out, size_t *out_len) {
    if (!rx || !rx->done) return POMPOM_LARGEFILE_REJECTED;
    if (out) *out = rx->plain;
    if (out_len) *out_len = rx->plain_len;
    return POMPOM_LARGEFILE_OK;
}
