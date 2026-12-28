#include "config.h"
#include <string.h>
#include "stftp-noise.h"
#include "crypto/monocypher.h"
#include "crypto/blake2.h"

void stftp_hmac(uint8_t out[32], const uint8_t key[32],
                const uint8_t *msg, size_t len)
{
    uint8_t pad[64], inner[32];
    blake2s_state st;
    int i;

    for (i = 0; i < 64; i++)
        pad[i] = (i < 32 ? key[i] : 0) ^ 0x36;
    blake2s_init(&st, 32);
    blake2s_update(&st, pad, 64);
    blake2s_update(&st, msg, len);
    blake2s_final(&st, inner, 32);
    for (i = 0; i < 64; i++)
        pad[i] ^= 0x36 ^ 0x5c;
    blake2s_init(&st, 32);
    blake2s_update(&st, pad, 64);
    blake2s_update(&st, inner, 32);
    blake2s_final(&st, out, 32);
    crypto_wipe(pad, sizeof pad);
    crypto_wipe(inner, sizeof inner);
    crypto_wipe(&st, sizeof st);
}

/* Noise HKDF with 2 or 3 outputs; out1 may alias ck */
static void hkdf(const uint8_t ck[32], const uint8_t *ikm, size_t len,
                 uint8_t *out1, uint8_t *out2, uint8_t *out3)
{
    uint8_t tmp[32], t[33], a[32], b[32];

    stftp_hmac(tmp, ck, ikm, len);
    t[0] = 1;
    stftp_hmac(a, tmp, t, 1);
    memcpy(t, a, 32);
    t[32] = 2;
    stftp_hmac(b, tmp, t, 33);
    if (out3) {
        memcpy(t, b, 32);
        t[32] = 3;
        stftp_hmac(out3, tmp, t, 33);
    }
    memcpy(out1, a, 32);
    memcpy(out2, b, 32);
    crypto_wipe(tmp, 32);
    crypto_wipe(t, 33);
    crypto_wipe(a, 32);
    crypto_wipe(b, 32);
}

static void mix_hash(struct stftp_hs *hs, const uint8_t *data, size_t len)
{
    blake2s_state st;

    blake2s_init(&st, 32);
    blake2s_update(&st, hs->h, 32);
    blake2s_update(&st, data, len);
    blake2s_final(&st, hs->h, 32);
}

static void mix_key(struct stftp_hs *hs, const uint8_t ikm[32])
{
    hkdf(hs->ck, ikm, 32, hs->ck, hs->k, NULL);
    hs->n = 0;
}

static void mix_psk(struct stftp_hs *hs)
{
    uint8_t th[32];

    hkdf(hs->ck, hs->psk, 32, hs->ck, th, hs->k);
    mix_hash(hs, th, 32);
    hs->n = 0;
    crypto_wipe(th, 32);
}

static void nonce_of(uint8_t nonce[12], uint64_t n)
{
    int i;

    memset(nonce, 0, 4);
    for (i = 0; i < 8; i++)
        nonce[4 + i] = n >> (8 * i);
}

void stftp_hs_init(struct stftp_hs *hs, int initiator, const uint8_t psk[32],
                   const uint8_t *prologue, size_t prologue_len)
{
    static const char name[] = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
    blake2s_state st;

    if (!hs)
        return;
    crypto_wipe(hs, sizeof *hs);       /* also erase any previous handshake */
    if (!psk || (prologue_len && !prologue))
        return;
    hs->initiator = initiator;
    memcpy(hs->psk, psk, 32);
    blake2s_init(&st, 32);
    blake2s_update(&st, name, sizeof name - 1);
    blake2s_final(&st, hs->h, 32);
    memcpy(hs->ck, hs->h, 32);
    mix_hash(hs, prologue, prologue_len);
}

/* A message is: e(32) | encrypted payload | tag(16) */
int stftp_hs_prepare(struct stftp_hs *hs, const uint8_t e_priv[32])
{
    uint8_t public[32], dh[32], zero[32] = { 0 };

    if (!hs || hs->initiator || hs->msg2_prepared || !e_priv)
        return -1;

    /* Do this before changing the handshake state.  A zero DH result rejects
     * low-order peer public keys; the same ephemeral key is used for msg2. */
    crypto_x25519_public_key(public, e_priv);
    crypto_x25519(dh, e_priv, hs->re);
    if (!crypto_verify32(dh, zero)) {
        crypto_wipe(dh, sizeof dh);
        return -1;
    }
    memcpy(hs->e_priv, e_priv, 32);
    memcpy(hs->e_pub, public, 32);
    mix_hash(hs, public, 32);
    mix_key(hs, public);
    mix_key(hs, dh);
    hs->msg2_prepared = 1;
    crypto_wipe(dh, sizeof dh);
    return 0;
}

size_t stftp_hs_write(struct stftp_hs *hs, const uint8_t e_priv[32],
                      const uint8_t *payload, size_t plen, uint8_t *out)
{
    struct stftp_hs tmp;
    uint8_t nonce[12], dh[32] = { 0 }, zero[32] = { 0 }, public[32];
    crypto_aead_ctx ctx;

    if (!hs || !out || (plen && !payload) || plen > (size_t)-1 - 48 ||
        (!hs->msg2_prepared && !e_priv) ||
        (hs->msg2_prepared && hs->initiator))
        return 0;

    /* A failed low-order-key check must not partially advance the handshake
     * or leave a public key in the output buffer.  Work on a copy and commit
     * only after the complete message has been written. */
    tmp = *hs;
    if (tmp.initiator)
        mix_psk(&tmp);          /* psk0: first message only */

    if (tmp.msg2_prepared) {
        /* stftp_hs_prepare() already mixed e_pub and the DH result. */
        memcpy(out, tmp.e_pub, 32);
    } else {
        memcpy(tmp.e_priv, e_priv, 32);
        crypto_x25519_public_key(public, tmp.e_priv);
        if (!tmp.initiator) {
            crypto_x25519(dh, tmp.e_priv, tmp.re);
            if (!crypto_verify32(dh, zero))
                goto fail;
        }
        mix_hash(&tmp, public, 32);
        mix_key(&tmp, public);  /* required in PSK handshakes */
        if (!tmp.initiator)
            mix_key(&tmp, dh);
        memcpy(out, public, 32);
    }
    nonce_of(nonce, tmp.n++);
    crypto_aead_init_ietf(&ctx, tmp.k, nonce);
    crypto_aead_write(&ctx, out + 32, out + 32 + plen, tmp.h, 32,
                      payload, plen);
    crypto_wipe(&ctx, sizeof ctx);
    mix_hash(&tmp, out + 32, plen + 16);
    *hs = tmp;
    crypto_wipe(&tmp, sizeof tmp);
    crypto_wipe(dh, sizeof dh);
    crypto_wipe(public, sizeof public);
    return plen + 48;

fail:
    crypto_wipe(&tmp, sizeof tmp);
    crypto_wipe(dh, sizeof dh);
    crypto_wipe(public, sizeof public);
    return 0;
}

int stftp_hs_read(struct stftp_hs *hs, const uint8_t *msg, size_t len,
                  uint8_t *payload, size_t *plen)
{
    struct stftp_hs tmp;
    uint8_t nonce[12], dh[32] = { 0 }, zero[32] = { 0 };
    crypto_aead_ctx ctx;
    size_t n;
    int rv;

    if (plen)
        *plen = 0;
    if (!hs || !msg || !plen || len < 48)
        return -1;
    n = len - 48;
    if (n && !payload)
        return -1;

    /* Authentication and low-order-key rejection are transactional: a bad
     * message must not consume the handshake state needed by a retry. */
    tmp = *hs;
    if (!tmp.initiator)
        mix_psk(&tmp);
    memcpy(tmp.re, msg, 32);
    mix_hash(&tmp, tmp.re, 32);
    mix_key(&tmp, tmp.re);
    if (tmp.initiator) {
        crypto_x25519(dh, tmp.e_priv, tmp.re);
        if (!crypto_verify32(dh, zero))
            goto fail;
        mix_key(&tmp, dh);
    }
    nonce_of(nonce, tmp.n++);
    crypto_aead_init_ietf(&ctx, tmp.k, nonce);
    rv = crypto_aead_read(&ctx, payload, msg + 32 + n, tmp.h, 32,
                          msg + 32, n);
    crypto_wipe(&ctx, sizeof ctx);
    if (rv)
        goto fail;
    mix_hash(&tmp, msg + 32, n + 16);
    *hs = tmp;
    *plen = n;
    crypto_wipe(&tmp, sizeof tmp);
    crypto_wipe(dh, sizeof dh);
    return 0;

fail:
    crypto_wipe(&tmp, sizeof tmp);
    crypto_wipe(dh, sizeof dh);
    return -1;
}

void stftp_hs_split(const struct stftp_hs *hs, uint8_t i2r[32],
                    uint8_t r2i[32])
{
    hkdf(hs->ck, (const uint8_t *)"", 0, i2r, r2i, NULL);
}
