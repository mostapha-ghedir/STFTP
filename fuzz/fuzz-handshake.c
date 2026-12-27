/*
 * Handshake: request/OACK parsing and authentication.
 *  mode 0  raw text as the request option value: must never crash
 *  mode 1  valid request with fuzzed P1/P2 payloads: must round-trip exactly
 *  mode 2  a valid request with one flipped bit: must be rejected
 *  mode 3  raw text as the OACK value; and a valid OACK with one flipped bit
 */
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    struct stftp_key key; struct stftp_keytab tab = { &key, 1 };
    struct stftp_hs c, s; struct stftp_session cs = { 0 }, ss = { 0 };
    uint8_t p1[STFTP_MAX_P1], p2[STFTP_MAX_P2], q[STFTP_MAX_P1 + 16], r[STFTP_MAX_P2 + 16];
    char value[STFTP_MAX_VALUE], v2[STFTP_MAX_VALUE], *text;
    size_t qn, rn, pl;
    uint8_t g2[STFTP_P2_PAD];
    size_t g2n = 0;
    int mode, op;

    if (n < 2) return 0;
    fz_key(&key); fz_seed(d, n);
    mode = d[0] & 3; op = 1 + ((d[0] >> 2) & 1);
    d += 1; n -= 1;
    text = malloc(n + 1); memcpy(text, d, n); text[n] = 0;
    /* a well-formed P2: non-empty strings, each ended by a NUL */
    g2n = n > STFTP_P2_PAD ? STFTP_P2_PAD : n;
    memcpy(g2, d, g2n);
    { size_t k; for (k = 0; k < g2n; k++) if (!g2[k] && (k == 0 || !g2[k - 1])) g2[k] = 'z'; }
    if (g2n) g2[g2n - 1] = 0;
    if (g2n > 1 && !g2[g2n - 2]) g2[g2n - 2] = 'z';   /* no empty last value */
    if (g2n == 1) g2n = 0;

    if (mode == 0) {
        stftp_server_request(&s, &tab, op, text, q, &qn);
    } else {
        pl = n > STFTP_MAX_P1 ? STFTP_MAX_P1 : n;
        REQUIRE(!stftp_client_request(&c, FZ_KID, key.psk, op, d, pl, value));
        if (mode == 1) {
            size_t l2 = g2n;
            REQUIRE(stftp_server_request(&s, &tab, op, value, q, &qn) == &key);
            REQUIRE(qn == pl && !memcmp(q, d, pl));
            REQUIRE(!stftp_server_reply(&s, g2, l2, v2, &ss));
            REQUIRE(!stftp_client_finish(&c, v2, r, &rn, &cs));
            REQUIRE(rn == l2 && !memcmp(r, g2, l2));
            {   /* the two sessions talk to each other */
                uint8_t pkt[4 + 8] = { 0, 3, 0, 1, 'f', 'u', 'z', 'z' }, w[64], o[64];
                int k = stftp_seal(&ss, pkt, sizeof pkt, w, sizeof w);
                REQUIRE(k == 12 + STFTP_TAG);
                REQUIRE(stftp_open(&cs, w, k, o, sizeof o) == 12 && !memcmp(o, pkt, 12));
            }
        } else if (mode == 2) {
            size_t len = strlen(value), bit = ((size_t)d[0] << 8 | (n > 1 ? d[1] : 0)) % (len * 8);
            char saved = value[bit / 8];
            /* flip one bit of the text, but only into another valid base64url character */
            static const char alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            char repl = alpha[(strchr(alpha, saved) - alpha + 1 + d[0] % 63) % 64];
            value[bit / 8] = repl;
            REQUIRE(!stftp_server_request(&s, &tab, op, value, q, &qn));
        } else {
            static const char alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            struct stftp_hs c2 = c;
            stftp_client_finish(&c2, text, r, &rn, &cs);
            stftp_end(&cs);
            REQUIRE(stftp_server_request(&s, &tab, op, value, q, &qn) == &key);
            REQUIRE(!stftp_server_reply(&s, g2, g2n, v2, &ss));
            {
                size_t len = strlen(v2), at = (n ? d[0] : 0) % len;
                v2[at] = alpha[(strchr(alpha, v2[at]) - alpha + 1 + (n > 1 ? d[1] % 63 : 0)) % 64];
                REQUIRE(stftp_client_finish(&c, v2, r, &rn, &cs));
            }
        }
    }
    stftp_end(&cs); stftp_end(&ss); free(text);
    return 0;
}
