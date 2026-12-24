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

    memset(hs, 0, sizeof *hs);
    hs->initiator = initiator;
    memcpy(hs->psk, psk, 32);
    blake2s_init(&st, 32);
    blake2s_update(&st, name, sizeof name - 1);
    blake2s_final(&st, hs->h, 32);
    memcpy(hs->ck, hs->h, 32);
    mix_hash(hs, prologue, prologue_len);
}

/* A message is: e(32) | encrypted payload | tag(16) */
size_t stftp_hs_write(struct stftp_hs *hs, const uint8_t e_priv[32],
                      const uint8_t *payload, size_t plen, uint8_t *out)
{
    uint8_t nonce[12], dh[32];
    crypto_aead_ctx ctx;

    if (hs->initiator)
        mix_psk(hs);            /* psk0: first message only */
    memcpy(hs->e_priv, e_priv, 32);
    crypto_x25519_public_key(out, hs->e_priv);
    mix_hash(hs, out, 32);
    mix_key(hs, out);           /* required in PSK handshakes */
    if (!hs->initiator) {
        crypto_x25519(dh, hs->e_priv, hs->re);
        mix_key(hs, dh);
        crypto_wipe(dh, 32);
    }
    nonce_of(nonce, hs->n++);
    crypto_aead_init_ietf(&ctx, hs->k, nonce);
    crypto_aead_write(&ctx, out + 32, out + 32 + plen, hs->h, 32,
                      payload, plen);
    crypto_wipe(&ctx, sizeof ctx);
    mix_hash(hs, out + 32, plen + 16);
    return plen + 48;
}

int stftp_hs_read(struct stftp_hs *hs, const uint8_t *msg, size_t len,
                  uint8_t *payload, size_t *plen)
{
    uint8_t nonce[12], dh[32];
    crypto_aead_ctx ctx;
    size_t n;
    int rv;

    if (len < 48)
        return -1;
    n = len - 48;
    if (!hs->initiator)
        mix_psk(hs);
    memcpy(hs->re, msg, 32);
    mix_hash(hs, hs->re, 32);
    mix_key(hs, hs->re);
    if (hs->initiator) {
        uint8_t zero[32] = { 0 };

        crypto_x25519(dh, hs->e_priv, hs->re);
        if (!crypto_verify32(dh, zero))
            return -1;
        mix_key(hs, dh);
        crypto_wipe(dh, 32);
    }
    nonce_of(nonce, hs->n++);
    crypto_aead_init_ietf(&ctx, hs->k, nonce);
    rv = crypto_aead_read(&ctx, payload, msg + 32 + n, hs->h, 32,
                          msg + 32, n);
    crypto_wipe(&ctx, sizeof ctx);
    if (rv)
        return -1;
    mix_hash(hs, msg + 32, n + 16);
    *plen = n;
    return 0;
}

void stftp_hs_split(const struct stftp_hs *hs, uint8_t i2r[32],
                    uint8_t r2i[32])
{
    hkdf(hs->ck, (const uint8_t *)"", 0, i2r, r2i, NULL);
}
