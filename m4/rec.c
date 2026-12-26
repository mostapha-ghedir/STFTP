#include <string.h>
#include <stdint.h>
#include "crypto/monocypher.h"
#define STFTP_TAG 16
#define OP_DATA 3
#define OP_ACK 4
#define OP_ERROR 5
struct stftp_session{uint8_t ktx[32],krx[32];uint64_t tx_hi,rx_hi;int active;};
static int seq_recover(uint64_t expected, uint16_t low, uint64_t *seq)
{
    int64_t v = (int64_t)(expected & ~(uint64_t)0xffff) + low;

    if (v - (int64_t)expected > 32767)
        v -= 65536;
    else if ((int64_t)expected - v > 32768)
        v += 65536;
    if (v < 0 || v >= (int64_t)1 << 56)
        return -1;
    *seq = v;
    return 0;
}

static void record_nonce(uint8_t nonce[12], uint16_t op, uint64_t seq)
{
    uint64_t n = ((uint64_t)op << 56) | seq;
    int i;

    memset(nonce, 0, 4);
    for (i = 0; i < 8; i++)
        nonce[4 + i] = n >> (8 * i);
}

/*
 * The nonce derives from the block number on the wire, so a retransmission
 * of the same packet produces identical bytes.
 */
int stftp_seal(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12];
    crypto_aead_ctx ctx;
    uint64_t seq = 0;
    uint16_t op;

    if (!s->active || len < 4 || len + STFTP_TAG > outsize)
        return -1;
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        if (seq_recover(s->tx_hi, (in[2] << 8) | in[3], &seq))
            return -1;
        if (seq > s->tx_hi)
            s->tx_hi = seq;
    } else if (op != OP_ERROR) {
        return -1;
    }
    record_nonce(nonce, op, seq);
    memcpy(o, in, 4);
    crypto_aead_init_ietf(&ctx, s->ktx, nonce);
    crypto_aead_write(&ctx, o + 4, o + len, o, 4, in + 4, len - 4);
    crypto_wipe(&ctx, sizeof ctx);
    return len + STFTP_TAG;
}

int stftp_open(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12];
    crypto_aead_ctx ctx;
    uint64_t seq = 0;
    uint16_t op;
    int plen = len - STFTP_TAG, rv;

    if (!s->active || plen < 4 || plen > outsize)
        return -1;
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        if (seq_recover(s->rx_hi, (in[2] << 8) | in[3], &seq))
            return -1;
    } else if (op != OP_ERROR) {
        return -1;
    }
    record_nonce(nonce, op, seq);
    crypto_aead_init_ietf(&ctx, s->krx, nonce);
    rv = crypto_aead_read(&ctx, o + 4, in + plen, in, 4, in + 4, plen - 4);
    crypto_wipe(&ctx, sizeof ctx);
    if (rv)
        return -1;
    if (o != in)
        memcpy(o, in, 4);
    if (seq > s->rx_hi)
        s->rx_hi = seq;
    return plen;
}

