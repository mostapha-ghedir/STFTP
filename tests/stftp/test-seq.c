/*
 * Sequence arithmetic, checked exhaustively against an independent
 * formulation: every 16-bit wire value against every position of the
 * expected number inside its 65536-block, at the start, in the middle and at
 * the 2^56 end of the range (5 blocks, 65536 x 65536 cases each).  Then the 64-entry "already sealed" window
 * against a plain set.  Includes stftp.c to reach its static functions.
 */
#include "../../common/stftp.c"
#include <stdio.h>

static int failed;

static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failed |= !ok;
}

/* Reference: the unique value congruent to low in [expected-32768, expected+32767] */
static int ref_recover(uint64_t expected, uint16_t low, uint64_t *seq)
{
    int64_t d = (int64_t)((uint16_t)(low - (uint16_t)expected));
    __int128 v;

    if (d > 32767)
        d -= 65536;
    v = (__int128)expected + d;
    if (v < 0 || v >= ((__int128)1 << 56))
        return -1;
    *seq = (uint64_t)v;
    return 0;
}

static int recover_all(void)
{
    static const uint64_t blocks[] = { 0, 65536, (1ull << 40) + 3 * 65536,
        (1ull << 56) - 2 * 65536, (1ull << 56) - 65536 };
    unsigned long long cases = 0, rejected = 0;
    size_t b;

    for (b = 0; b < sizeof blocks / sizeof *blocks; b++) {
        uint64_t base = blocks[b] & ~0xffffull;
        uint32_t lo, w;

        for (lo = 0; lo < 65536; lo++) {
            uint64_t expected = base + lo;

            for (w = 0; w < 65536; w++) {
                uint64_t a, r;
                int ra = seq_recover(expected, w, &a), rr = ref_recover(expected, w, &r);

                cases++;
                if (ra != rr || (!ra && a != r))
                    return 0;
                if (!ra) {
                    int64_t diff = (int64_t)a - (int64_t)expected;

                    if ((a & 0xffff) != w || diff < -32768 || diff > 32767 ||
                        a >= (1ull << 56))
                        return 0;
                } else {
                    rejected++;
                }
            }
        }
    }
    printf("     %llu cases, %llu rejected at the range ends\n", cases, rejected);
    return 1;
}

static int window(void)
{
    static uint8_t used[1 << 16];       /* reference set for sequences 0..65535 */
    struct stftp_session s = { 0 };
    uint64_t x = 88172645463325252ull, hi = 0;
    unsigned long i;

    s.active = true;
    for (i = 0; i < 3000000; i++) {
        uint64_t seq;
        int fresh;

        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        /* mostly near the highest sequence, sometimes far behind or ahead */
        seq = hi + (x % 100) - 70 + ((x >> 40) % 997 == 0 ? 500 : 0);
        if ((int64_t)seq < 0 || seq >= 65536)
            continue;
        fresh = !used[seq] && (seq > hi || hi - seq < 64);
        if (seq == 0 && hi == 0 && !used[0] && !s.tx_sealed)
            fresh = 1;
        if (seq_unused(&s, seq) != fresh)
            return 0;
        if (fresh) {
            seq_mark(&s, seq);
            used[seq] = 1;
            if (seq > hi)
                hi = seq;
        }
    }
    return 1;
}

int main(void)
{
    check("seq_recover agrees with the reference for all 16-bit values", recover_all());
    check("sealed-sequence window agrees with a plain set", window());
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
