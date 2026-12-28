#ifndef STFTP_NOISE_H
#define STFTP_NOISE_H

/* Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s */

#include <stddef.h>
#include <stdint.h>

struct stftp_hs {
    uint8_t ck[32], h[32], k[32];
    uint64_t n;
    uint8_t psk[32], e_priv[32], re[32];
    uint8_t e_pub[32];          /* prepared responder ephemeral public key */
    int initiator;
    int msg2_prepared;          /* responder msg2 key schedule is complete */
};

void stftp_hs_init(struct stftp_hs *, int initiator, const uint8_t psk[32],
                   const uint8_t *prologue, size_t prologue_len);
/* out needs plen + 48 bytes. e_priv is 32 fresh random bytes, or NULL
 * after stftp_hs_prepare(). Returns zero for invalid input or a low-order
 * peer key. */
size_t stftp_hs_write(struct stftp_hs *, const uint8_t e_priv[32],
                      const uint8_t *payload, size_t plen, uint8_t *out);
/* Prepare a responder's msg2 ephemeral key and validate the peer key.  The
 * caller supplies fresh random e_priv; no handshake output is produced yet. */
int stftp_hs_prepare(struct stftp_hs *, const uint8_t e_priv[32]);
/* payload needs len - 48 bytes. Returns 0, or -1 if invalid. */
int stftp_hs_read(struct stftp_hs *, const uint8_t *msg, size_t len,
                  uint8_t *payload, size_t *plen);
void stftp_hs_split(const struct stftp_hs *, uint8_t i2r[32], uint8_t r2i[32]);
void stftp_hmac(uint8_t out[32], const uint8_t key[32],
                const uint8_t *msg, size_t len);

#endif
