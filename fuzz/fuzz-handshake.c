/*
 * Handshake: request/OACK parsing and authentication.
 *  mode 0  raw text as the request option value: must never crash
 *  mode 1  valid request with fuzzed P1/P2 payloads: must round-trip exactly
 *  mode 2  a valid request with one flipped bit: must be rejected
 *  mode 3  raw text as the OACK value; and a valid OACK with one flipped bit
 */
#include "common.h"

static const char fz_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* Build a sequence of non-empty name/value pairs.  Arbitrary nonzero bytes
 * are intentional: P2 validation is structural, not an option-name whitelist. */
static size_t fz_make_p2(uint8_t *out, const uint8_t *d, size_t n)
{
    size_t pos = 0, pair, pairs = 1 + d[0] % 3;

    for (pair = 0; pair < pairs; pair++) {
        size_t nl = 1 + d[(pair * 2) % n] % 8;
        size_t vl = 1 + d[(pair * 2 + 1) % n] % 16;
        size_t j;

        if (pos + nl + 1 + vl + 1 > STFTP_P2_PAD)
            break;
        for (j = 0; j < nl; j++)
            out[pos++] = 1 + d[(pair * 2 + j + 2) % n] % 255;
        out[pos++] = 0;
        for (j = 0; j < vl; j++)
            out[pos++] = 1 + d[(pair * 2 + j + 2) % n] % 255;
        out[pos++] = 0;
    }
    return pos;
}

/* Change one significant base64url character.  The final character can
 * contain unused padding bits, so exclude it from this mutation test. */
static bool fz_mutate_b64(char *value, size_t selector)
{
    size_t len = strlen(value), at;
    const char *p;

    if (len < 2)
        return false;
    at = selector % (len - 1);
    p = strchr(fz_alpha, value[at]);
    if (!p)
        return false;
    value[at] = fz_alpha[(p - fz_alpha + 1 + selector % 63) % 64];
    return true;
}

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
    text = malloc(n + 1);
    if (!text) return 0;
    memcpy(text, d, n); text[n] = 0;
    g2n = fz_make_p2(g2, d, n);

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
            size_t selector = ((size_t)d[0] << 8) | (n > 1 ? d[1] : 0);
            REQUIRE(fz_mutate_b64(value, selector));
            REQUIRE(!stftp_server_request(&s, &tab, op, value, q, &qn));
        } else {
            struct stftp_hs c2 = c;
            size_t selector = n ? d[0] : 0;
            stftp_client_finish(&c2, text, r, &rn, &cs);
            stftp_end(&cs);
            REQUIRE(stftp_server_request(&s, &tab, op, value, q, &qn) == &key);
            REQUIRE(!stftp_server_reply(&s, g2, g2n, v2, &ss));
            REQUIRE(fz_mutate_b64(v2, selector));
            REQUIRE(stftp_client_finish(&c, v2, r, &rn, &cs));
        }
    }
    stftp_end(&cs); stftp_end(&ss); free(text);
    return 0;
}
