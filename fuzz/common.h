/* Shared helpers for the libFuzzer harnesses. Compiled with -DSTFTP_TEST. */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stftp.h"

#define REQUIRE(c) do { if (!(c)) { fprintf(stderr, "invariant violated: %s (%s:%d)\n", #c, __FILE__, __LINE__); abort(); } } while (0)

/* Deterministic randomness, seeded from the input: a crash reproduces */
static uint64_t fz_state;
static void fz_rng(void *buf, size_t len)
{
    uint8_t *p = buf;

    while (len--) {
        fz_state ^= fz_state << 13; fz_state ^= fz_state >> 7; fz_state ^= fz_state << 17;
        *p++ = fz_state >> 24;
    }
}
static void fz_seed(const uint8_t *d, size_t n)
{
    uint64_t h = 1469598103934665603ull;

    while (n--) { h ^= *d++; h *= 1099511628211ull; }
    fz_state = h ? h : 1;
    stftp_test_rng = fz_rng;
}

static const uint8_t FZ_KID[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
static void fz_key(struct stftp_key *k)
{
    memset(k, 0, sizeof *k);
    memcpy(k->kid, FZ_KID, 8);
    memset(k->psk, 0x5a, 32);
    k->rd = k->wr = true;
    k->dir = (char *)"/";
    k->max_size = 1;
}
#endif
