/*
 * Sequence arithmetic, checked exhaustively against an independent
 * formulation: every 16-bit wire value against every position of the
 * expected number inside its 65536-block, at the start, in the middle and at
 * the 2^56 end of the range (5 blocks, 65536 x 65536 cases each).  Then the 64-entry "already sealed" window
 * against a plain set.  Includes stftp.c to reach its static functions.
 * The default is a sanitizer-friendly edge grid; --exhaustive retains the
 * full 16-bit cross-product, and --quick explicitly selects the short run.
 */
#include "../../common/stftp.c"
#include <stdio.h>
#include <string.h>

static int failed;
static int quick = 1;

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
        static const uint32_t edges[] = { 0, 1, 32767, 32768, 65535 };
        size_t li, wi, nvalues = quick ? sizeof edges / sizeof *edges : 65536;

        for (li = 0; li < nvalues; li++) {
            uint32_t lo = quick ? edges[li] : (uint32_t)li;
            uint64_t expected = base + lo;

            for (wi = 0; wi < nvalues; wi++) {
                uint32_t w = quick ? edges[wi] : (uint32_t)wi;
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
    unsigned long i, iterations = quick ? 10000 : 3000000;

    s.active = true;
    for (i = 0; i < iterations; i++) {
        uint64_t seq;
        int fresh;

        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        /* mostly near the highest sequence, sometimes far behind or ahead */
        seq = hi + (x % 100) - 70 + ((x >> 40) % 997 == 0 ? 500 : 0);
        if ((int64_t)seq < 0 || seq >= 65536)
            continue;
        fresh = !used[seq] && (seq > hi || hi - seq < 64);
        if (seq == 0 && hi == 0 && !used[0] && !s.tx_windows[STFTP_WINDOW_DATA].used)
            fresh = 1;
        if (seq_unused_op(&s, seq, OP_DATA) != fresh)
            return 0;
        if (fresh) {
            seq_mark_op(&s, seq, OP_DATA);
            used[seq] = 1;
            if (seq > hi)
                hi = seq;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--exhaustive"))
        quick = 0;
    else if (argc != 1 && !(argc == 2 && !strcmp(argv[1], "--quick")))
        return 2;
    check(quick ? "seq_recover agrees with the reference edge grid" :
          "seq_recover agrees with the reference for all 16-bit values",
          recover_all());
    check("sealed-sequence window agrees with a plain set", window());
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
