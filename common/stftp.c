#include "stftp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>


static int hex_decode(const char *s, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char c1 = s[2*i], c2 = s[2*i+1];
        int v1 = (c1 >= '0' && c1 <= '9') ? c1-'0' : (c1 >= 'a' && c1 <= 'f') ? c1-'a'+10 : (c1 >= 'A' && c1 <= 'F') ? c1-'A'+10 : -1;
        int v2 = (c2 >= '0' && c2 <= '9') ? c2-'0' : (c2 >= 'a' && c2 <= 'f') ? c2-'a'+10 : (c2 >= 'A' && c2 <= 'F') ? c2-'A'+10 : -1;
        if (v1 < 0 || v2 < 0) return -1;
        out[i] = (uint8_t)((v1 << 4) | v2);
    }
    return 0;
}

int stftp_load_server_keys(const char *path, stftp_key_table_t *table) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    if (st.st_mode & (S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH)) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[8192];
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') continue;
        char kid_hex[17], psk_hex[65], rights[4], directory[4096];
        unsigned long max_size;
        if (sscanf(p, "%16s %64s %3s %4095s %lu", kid_hex, psk_hex, rights, directory, &max_size) != 5) {
            fclose(f); return -1;
        }
        if (strlen(kid_hex) != 16 || strlen(psk_hex) != 64) { fclose(f); return -1; }
        stftp_key_t key;
        if (hex_decode(kid_hex, key.kid, 8) != 0) { fclose(f); return -1; }
        if (hex_decode(psk_hex, key.psk, 32) != 0) { fclose(f); return -1; }
        strncpy(key.rights, rights, 3); key.rights[3] = '\0';
        strncpy(key.directory, directory, 4095); key.directory[4095] = '\0';
        key.max_size = max_size;
        if (table->count == table->cap) {
            table->cap = table->cap ? table->cap * 2 : 16;
            table->keys = realloc(table->keys, table->cap * sizeof(stftp_key_t));
        }
        size_t lo = 0, hi = table->count;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (memcmp(table->keys[mid].kid, key.kid, 8) < 0) lo = mid + 1;
            else hi = mid;
        }
        memmove(&table->keys[lo + 1], &table->keys[lo], (table->count - lo) * sizeof(stftp_key_t));
        table->keys[lo] = key;
        table->count++;
    }
    fclose(f);
    return 0;
}

int stftp_load_client_key(const char *path, uint8_t kid[8], uint8_t psk[32]) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    if (st.st_mode & (S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH)) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[8192];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') continue;
        char kid_hex[17], psk_hex[65];
        if (sscanf(p, "%16s %64s", kid_hex, psk_hex) != 2) { fclose(f); return -1; }
        if (strlen(kid_hex) != 16 || strlen(psk_hex) != 64) { fclose(f); return -1; }
        if (found) { fclose(f); return -1; }
        if (hex_decode(kid_hex, kid, 8) != 0) { fclose(f); return -1; }
        if (hex_decode(psk_hex, psk, 32) != 0) { fclose(f); return -1; }
        found = 1;
    }
    fclose(f);
    return found ? 0 : -1;
}

int stftp_lookup_key(const stftp_key_table_t *table, const uint8_t kid[8], stftp_key_t *out) {
    size_t lo = 0, hi = table->count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int cmp = memcmp(table->keys[mid].kid, kid, 8);
        if (cmp == 0) { *out = table->keys[mid]; return 0; }
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return -1;
}

int stftp_x25519(uint8_t shared[32], const uint8_t priv[32],
                  const uint8_t pub[32]) {
    crypto_x25519(shared, priv, pub);
    int zero = 1;
    for (int i = 0; i < 32; i++) {
        if (shared[i]) { zero = 0; break; }
    }
    if (zero) { crypto_wipe(shared, 32); return -1; }
    return 0;
}

#define HMAC_B 64
void hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen,
                  const uint8_t *msg, size_t msglen) {
    uint8_t k[HMAC_B];
    if (keylen > HMAC_B) {
        blake2s_state st;
        blake2s_init(&st, 32);
        blake2s_update(&st, key, keylen);
        blake2s_final(&st, k, 32);
        for (size_t i = 32; i < HMAC_B; i++) k[i] = 0;
    } else {
        if (keylen) memcpy(k, key, keylen);
        for (size_t i = keylen; i < HMAC_B; i++) k[i] = 0;
    }
    uint8_t ipad[HMAC_B], opad[HMAC_B];
    for (size_t i = 0; i < HMAC_B; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    uint8_t inner[32];
    blake2s_state st;
    blake2s_init(&st, 32);
    blake2s_update(&st, ipad, HMAC_B);
    blake2s_update(&st, msg, msglen);
    blake2s_final(&st, inner, 32);

    blake2s_init(&st, 32);
    blake2s_update(&st, opad, HMAC_B);
    blake2s_update(&st, inner, 32);
    blake2s_final(&st, out, 32);

    crypto_wipe(k, HMAC_B);
    crypto_wipe(ipad, HMAC_B);
    crypto_wipe(opad, HMAC_B);
    crypto_wipe(inner, 32);
}