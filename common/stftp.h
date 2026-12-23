#ifndef STFTP_H
#define STFTP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include "crypto/monocypher.h"
#include "crypto/blake2.h"
#include "stftp-noise.h"

typedef struct {
    uint8_t kid[8];
    uint8_t psk[32];
    char rights[4];
    char directory[4096];
    size_t max_size;
} stftp_key_t;

typedef struct {
    stftp_key_t *keys;
    size_t count;
    size_t cap;
} stftp_key_table_t;

int stftp_load_server_keys(const char *path, stftp_key_table_t *table);
int stftp_load_client_key(const char *path, uint8_t kid[8], uint8_t psk[32]);
int stftp_lookup_key(const stftp_key_table_t *table, const uint8_t kid[8], stftp_key_t *out);

int stftp_x25519(uint8_t shared[32], const uint8_t priv[32],
                  const uint8_t pub[32]);
void hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen,
                  const uint8_t *msg, size_t msglen);

#endif