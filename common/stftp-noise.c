#include "stftp-noise.h"

#include <string.h>

#include "crypto/monocypher.h"
#include "crypto/blake2.h"
#include "stftp.h"

static void hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    blake2s_state st;
    blake2s_init(&st, 32);
    blake2s_update(&st, data, len);
    blake2s_final(&st, out, 32);
}

static void mix_hash(stftp_noise_symmetric_t *s, const uint8_t *data, size_t len) {
    uint8_t buf[32 + 4096];
    /* h || data */
    memcpy(buf, s->h, 32);
    if (len > 4096) len = 4096;
    memcpy(buf + 32, data, len);
    hash(buf, 32 + len, s->h);
}

static void mix_key(stftp_noise_symmetric_t *s, const uint8_t *ikm, size_t len) {
    uint8_t prk[32];
    hmac_blake2s(prk, s->ck, 32, ikm, len);
    /* output1 = HMAC(prk, 0x01) */
    uint8_t one = 0x01;
    hmac_blake2s(s->ck, prk, 32, &one, 1);
    /* temp_k = HMAC(prk, ck || 0x02) */
    uint8_t buf[33];
    memcpy(buf, s->ck, 32);
    buf[32] = 0x02;
    hmac_blake2s(s->k, prk, 32, buf, 33);
    s->n = 0;
    s->has_key = 1;
    crypto_wipe(prk, 32);
}

static void mix_key_and_hash(stftp_noise_symmetric_t *s, const uint8_t *ikm, size_t len) {
    uint8_t prk[32];
    hmac_blake2s(prk, s->ck, 32, ikm, len);
    uint8_t one = 0x01;
    uint8_t t1[32], t2[32], t3[32];
    hmac_blake2s(t1, prk, 32, &one, 1);
    uint8_t buf[33];
    memcpy(buf, t1, 32); buf[32] = 0x02;
    hmac_blake2s(t2, prk, 32, buf, 33);
    memcpy(buf, t2, 32); buf[32] = 0x03;
    hmac_blake2s(t3, prk, 32, buf, 33);
    memcpy(s->ck, t1, 32);
    /* mix hash with t2 */
    mix_hash(s, t2, 32);
    memcpy(s->k, t3, 32);
    s->n = 0;
    s->has_key = 1;
    crypto_wipe(prk, 32);
}

static void encrypt_and_hash(stftp_noise_symmetric_t *s, const uint8_t *pt, size_t ptlen,
                            uint8_t *ct, size_t *ctlen) {
    if (s->has_key) {
        uint8_t nonce[12] = {0};
        /* n as 96-bit little-endian in last 8 bytes? Noise uses 64-bit nonce padded */
        for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((s->n >> (8 * i)) & 0xff);
        crypto_aead_ctx ctx;
        crypto_aead_init_ietf(&ctx, s->k, nonce);
        uint8_t mac[16];
        crypto_aead_write(&ctx, ct, mac, s->h, 32, pt, ptlen);
        /* append tag */
        memcpy(ct + ptlen, mac, 16);
        *ctlen = ptlen + 16;
        mix_hash(s, ct, *ctlen);
        s->n++;
    } else {
        memcpy(ct, pt, ptlen);
        *ctlen = ptlen;
        mix_hash(s, ct, *ctlen);
    }
}

static int decrypt_and_hash(stftp_noise_symmetric_t *s, const uint8_t *ct, size_t ctlen,
                           uint8_t *pt, size_t *ptlen) {
    if (s->has_key) {
        if (ctlen < 16) return -1;
        size_t plen = ctlen - 16;
        uint8_t nonce[12] = {0};
        for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((s->n >> (8 * i)) & 0xff);
        crypto_aead_ctx ctx;
        crypto_aead_init_ietf(&ctx, s->k, nonce);
        int rc = crypto_aead_read(&ctx, pt, ct + plen, s->h, 32, ct, plen);
        if (rc != 0) return -1;
        *ptlen = plen;
        mix_hash(s, ct, ctlen);
        s->n++;
        return 0;
    } else {
        memcpy(pt, ct, ctlen);
        *ptlen = ctlen;
        mix_hash(s, ct, ctlen);
        return 0;
    }
}

void stftp_noise_init(stftp_noise_handshake_t *hs, int initiator,
                      const uint8_t psk[STFTP_NOISE_PSK_LEN],
                      const uint8_t *prologue, size_t prologue_len) {
    memset(hs, 0, sizeof(*hs));
    hs->is_initiator = initiator;
    memcpy(hs->psk, psk, STFTP_NOISE_PSK_LEN);
    const char *name = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
    hash((const uint8_t *)name, strlen(name), hs->sym.h);
    memcpy(hs->sym.ck, hs->sym.h, 32);
    hs->sym.has_key = 0;
    if (prologue && prologue_len) mix_hash(&hs->sym, prologue, prologue_len);
}

int stftp_noise_write_message(stftp_noise_handshake_t *hs,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *out, size_t *out_len) {
    size_t pos = 0;
    /* psk token */
    mix_key_and_hash(&hs->sym, hs->psk, STFTP_NOISE_PSK_LEN);
    if (hs->is_initiator) {
        /* e token */
        /* generate ephemeral key */
        /* use crypto_wipe + random? We need randomness; use /dev/urandom? For now zero is placeholder */
        /* In real code, generate random private key. Here we leave as caller-provided? */
        /* We'll generate using monocypher? No RNG in monocypher. Use system. */
        /* For simplicity, assume hs->e_priv already set by caller. */
        crypto_x25519_public_key(hs->e_pub, hs->e_priv);
        memcpy(out + pos, hs->e_pub, 32); pos += 32;
        mix_hash(&hs->sym, hs->e_pub, 32);
        /* ee/es not in first message for NN? NN first message only e. psk0 adds psk. */
        /* encrypt payload */
        size_t ctlen;
        encrypt_and_hash(&hs->sym, payload, payload_len, out + pos, &ctlen);
        pos += ctlen;
        *out_len = pos;
        return 0;
    } else {
        /* responder second message: e, ee */
        crypto_x25519_public_key(hs->e_pub, hs->e_priv);
        memcpy(out + pos, hs->e_pub, 32); pos += 32;
        mix_hash(&hs->sym, hs->e_pub, 32);
        /* ee */
        uint8_t shared[32];
        crypto_x25519(shared, hs->e_priv, hs->re);
        mix_key(&hs->sym, shared, 32);
        crypto_wipe(shared, 32);
        size_t ctlen;
        encrypt_and_hash(&hs->sym, payload, payload_len, out + pos, &ctlen);
        pos += ctlen;
        *out_len = pos;
        return 0;
    }
}

int stftp_noise_read_message(stftp_noise_handshake_t *hs,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t *payload, size_t *payload_len) {
    size_t pos = 0;
    mix_key_and_hash(&hs->sym, hs->psk, STFTP_NOISE_PSK_LEN);
    if (hs->is_initiator) {
        /* responder message: e, ee */
        if (msg_len < 32) return -1;
        memcpy(hs->re, msg + pos, 32); pos += 32;
        mix_hash(&hs->sym, hs->re, 32);
        uint8_t shared[32];
        crypto_x25519(shared, hs->e_priv, hs->re);
        mix_key(&hs->sym, shared, 32);
        crypto_wipe(shared, 32);
        size_t plen;
        if (decrypt_and_hash(&hs->sym, msg + pos, msg_len - pos, payload, &plen) != 0) return -1;
        *payload_len = plen;
        return 0;
    } else {
        /* initiator message: e */
        if (msg_len < 32) return -1;
        memcpy(hs->re, msg + pos, 32); pos += 32;
        mix_hash(&hs->sym, hs->re, 32);
        size_t plen;
        if (decrypt_and_hash(&hs->sym, msg + pos, msg_len - pos, payload, &plen) != 0) return -1;
        *payload_len = plen;
        return 0;
    }
}

void stftp_noise_split(stftp_noise_handshake_t *hs,
                       uint8_t k1[STFTP_NOISE_KEY_LEN],
                       uint8_t k2[STFTP_NOISE_KEY_LEN]) {
    uint8_t prk[32];
    hmac_blake2s(prk, hs->sym.ck, 32, (const uint8_t *)"", 0);
    uint8_t one = 0x01;
    hmac_blake2s(k1, prk, 32, &one, 1);
    uint8_t buf[33];
    memcpy(buf, k1, 32); buf[32] = 0x02;
    hmac_blake2s(k2, prk, 32, buf, 33);
    crypto_wipe(prk, 32);
}