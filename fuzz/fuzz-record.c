/*
 * Record layer between two sessions that share keys. The input is a program
 * of operations. Invariants: whatever one side seals, the other opens to the
 * same bytes, or refuses; a damaged record never opens; the same
 * (type, sequence) is never sealed twice; arbitrary bytes never crash.
 */
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    struct stftp_key key; struct stftp_keytab tab = { &key, 1 };
    struct stftp_hs c, s; struct stftp_session cs = { 0 }, ss = { 0 };
    uint8_t v1[STFTP_MAX_P1], v2[STFTP_MAX_P2];
    char value[STFTP_MAX_VALUE], v2s[STFTP_MAX_VALUE];
    uint8_t wire[2048], plain[2048], pkt[1100];
    size_t qn, rn, i = 0;
    int guard = 0;
    int err_done[2] = { 0, 0 };         /* ERROR sealed by [side] */

    if (n < 4) return 0;
    fz_key(&key); fz_seed(d, n);
    if (stftp_client_request(&c, FZ_KID, key.psk, 1, (const uint8_t *)"f\0octet\0", 8, value) ||
        stftp_server_request(&s, &tab, 1, value, v1, &qn) != &key ||
        stftp_server_reply(&s, (const uint8_t *)"", 0, v2s, &ss) ||
        stftp_client_finish(&c, v2s, v2, &rn, &cs))
        abort();
    cs.window = ss.window = 1;

    while (i + 3 < n && guard++ < 200) {
        int side = d[i] & 1, op = (d[i] >> 1) & 3, len = d[i + 2] % 200;
        uint32_t seq = ((uint32_t)d[i + 1] << 8 | d[i + 3]) + ((d[i] >> 3) ? 65536u * (d[i] >> 3) : 0);
        struct stftp_session *tx = side ? &ss : &cs, *rx = side ? &cs : &ss;
        int k;

        i += 4;
        if (op == 0 || op == 1) {                  /* DATA or ACK */
            uint8_t type = op ? 4 : 3;
            int plen = 4 + (type == 4 ? 0 : len);

            pkt[0] = 0; pkt[1] = type; pkt[2] = seq >> 8; pkt[3] = seq;
            for (k = 0; k < len; k++) pkt[4 + k] = d[(i + k) % n];
            k = stftp_seal(tx, pkt, plen, wire, sizeof wire);
            if (k >= 0) {
                REQUIRE(k == plen + STFTP_TAG);
                /* the same nonce is never used twice, even for identical bytes */
                REQUIRE(stftp_seal(tx, pkt, plen, plain, sizeof plain) == -1);
                if (stftp_open(rx, wire, k, plain, sizeof plain) >= 0) {
                    REQUIRE(!memcmp(plain, pkt, plen));
                }
                /* a damaged copy never opens */
                wire[d[i % n] % k] ^= 1 << (d[(i + 1) % n] & 7);
                REQUIRE(stftp_open(rx, wire, k, plain, sizeof plain) < 0);
            }
        } else if (op == 2) {                      /* garbage as a record */
            for (k = 0; k < len; k++) wire[k] = d[(i + k) % n];
            stftp_open(rx, wire, len, plain, sizeof plain);
        } else {                                   /* an ERROR record, at most once */
            pkt[0] = 0; pkt[1] = 5; pkt[2] = 0; pkt[3] = 1; memcpy(pkt + 4, "err\0", 4);
            k = stftp_seal(tx, pkt, 8, wire, sizeof wire);
            REQUIRE(k == (err_done[side] ? -1 : 8 + STFTP_TAG));   /* the first works, every later one is refused */
            err_done[side] = 1;
        }
    }
    stftp_end(&cs); stftp_end(&ss);
    return 0;
}
