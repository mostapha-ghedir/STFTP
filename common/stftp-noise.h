#ifndef STFTP_NOISE_H
#define STFTP_NOISE_H

#include <stddef.h>
#include <stdint.h>

#define STFTP_NOISE_PSK_LEN 32
#define STFTP_NOISE_HASH_LEN 32
#define STFTP_NOISE_KEY_LEN 32

typedef struct {
    uint8_t ck[STFTP_NOISE_HASH_LEN];
    uint8_t h[STFTP_NOISE_HASH_LEN];
    uint8_t k[STFTP_NOISE_KEY_LEN];
    uint64_t n;
    int has_key;
} stftp_noise_symmetric_t;

typedef struct {
    stftp_noise_symmetric_t sym;
    uint8_t e_priv[32];
    uint8_t e_pub[32];
    uint8_t re[32];
    uint8_t psk[STFTP_NOISE_PSK_LEN];
    int is_initiator;
} stftp_noise_handshake_t;

void stftp_noise_init(stftp_noise_handshake_t *hs, int initiator,
                      const uint8_t psk[STFTP_NOISE_PSK_LEN],
                      const uint8_t *prologue, size_t prologue_len);

int stftp_noise_write_message(stftp_noise_handshake_t *hs,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *out, size_t *out_len);

int stftp_noise_read_message(stftp_noise_handshake_t *hs,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t *payload, size_t *payload_len);

void stftp_noise_split(stftp_noise_handshake_t *hs,
                       uint8_t k1[STFTP_NOISE_KEY_LEN],
                       uint8_t k2[STFTP_NOISE_KEY_LEN]);

#endif