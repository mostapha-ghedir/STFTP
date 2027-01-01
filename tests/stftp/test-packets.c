/*
 * Complete packets, byte for byte.  vectors.txt is written by gen-vectors.py
 * from the independent Python implementation; this rebuilds every packet with
 * the C code from the same keys and ephemeral secrets.  Built with -DSTFTP_TEST.
 * usage: test-packets [vectors.txt]
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stftp.h"
#include "crypto/monocypher.h"

#define MAXV 4096
static struct { char name[32]; uint8_t d[MAXV]; size_t n; } v[64];
static int nv, failed;
static uint8_t rng[2][32];
static int rngn;

static void rng_fill(void *buf, size_t len)
{
    memcpy(buf, rng[rngn++ & 1], len);
}

static const uint8_t *get(const char *name, size_t *n)
{
    int i;

    for (i = 0; i < nv; i++)
        if (!strcmp(v[i].name, name)) {
            if (n)
                *n = v[i].n;
            return v[i].d;
        }
    fprintf(stderr, "missing vector %s\n", name);
    exit(2);
}

static void check(const char *name, const uint8_t *got, size_t n)
{
    size_t m;
    const uint8_t *want = get(name, &m);
    int ok = n == m && !memcmp(got, want, n);

    printf("%s %s (%zu bytes)\n", ok ? "PASS" : "FAIL", name, n);
    failed |= !ok;
}

static int load(const char *path)
{
    char line[2 * MAXV + 64];
    FILE *f = fopen(path, "r");

    if (!f)
        return -1;
    while (fgets(line, sizeof line, f) && nv < 64) {
        char *sp = strchr(line, ' '), *h;
        size_t i;

        if (!sp)
            continue;
        *sp = 0;
        strncpy(v[nv].name, line, sizeof v[nv].name - 1);
        for (h = sp + 1, i = 0; h[0] >= '0' && h[1] >= '0'; h += 2, i++) {
            unsigned x;

            sscanf(h, "%2x", &x);
            v[nv].d[i] = x;
        }
        v[nv].n = i;
        nv++;
    }
    fclose(f);
    return 0;
}

static size_t frame_request(uint8_t *o, int op, const char *value)
{
    size_t n = 0, l = strlen(value) + 1;

    o[n++] = 0; o[n++] = op; o[n++] = 0;
    memcpy(o + n, "octet\0noisetftp\0", 16); n += 16;
    memcpy(o + n, value, l);
    return n + l;
}

static size_t frame_oack(uint8_t *o, const char *value)
{
    size_t l = strlen(value) + 1;

    memcpy(o, "\0\6noisetftp\0", 12);
    memcpy(o + 12, value, l);
    return 12 + l;
}

static void p2_check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failed |= !ok;
}

/* Exercise the client with authenticated, deliberately malformed P2 payloads.
 * The server-side Noise message is built directly because stftp_server_reply()
 * correctly refuses to generate some of these malformed logical values. */
static void p2_case(const char *name, const uint8_t *payload, size_t payload_len,
                    int want_success, size_t want_len)
{
    struct stftp_key key = { 0 };
    struct stftp_keytab tab = { &key, 1 };
    struct stftp_hs c, s;
    struct stftp_session session = { 0 };
    uint8_t p1[] = "f\0octet\0", decrypted[STFTP_MAX_P1];
    uint8_t msg[STFTP_MAX_P2 + 48], out[STFTP_MAX_P2];
    char request[STFTP_MAX_VALUE], reply[STFTP_MAX_VALUE];
    size_t p1len = 0, msglen, outlen = 0;
    int rc, ok, server_rejected = 1;

    memcpy(key.kid, "\1\2\3\4\5\6\7\10", 8);
    memset(key.psk, 0x42, sizeof key.psk);
    key.rd = key.wr = true;
    key.dir = "/";
    key.max_size = 1000000;
    rngn = 0;
    stftp_test_rng = rng_fill;
    if (stftp_client_request(&c, key.kid, key.psk, 1, p1, sizeof p1 - 1,
                             request) ||
        !stftp_server_request(&s, &tab, 1, request, decrypted, &p1len) ||
        stftp_server_prepare(&s)) {
        p2_check(name, 0);
        return;
    }
    if (!want_success) {
        struct stftp_hs rejected = s;
        struct stftp_session rejected_session = { 0 };
        char rejected_value[STFTP_MAX_VALUE];

        server_rejected = stftp_server_reply(&rejected, payload, payload_len,
                                              rejected_value,
                                              &rejected_session) == -1 &&
                          !rejected_session.active;
        stftp_wipe(&rejected, sizeof rejected);
        stftp_end(&rejected_session);
    }
    msglen = stftp_hs_write(&s, NULL, payload, payload_len, msg);
    stftp_b64_encode(msg, msglen, reply);
    memset(out, 0xa5, sizeof out);
    rc = stftp_client_finish(&c, reply, out, &outlen, &session);
    if (want_success) {
        ok = !rc && session.active && outlen == want_len &&
             (!want_len || !memcmp(out, payload, want_len));
    } else {
        /* Invalid input must not activate a session or invent an output byte. */
        ok = rc && !session.active && outlen == 0 &&
             out[0] == 0xa5 && out[STFTP_P2_PAD] == 0xa5;
    }
    ok &= server_rejected;
    p2_check(name, ok);
    stftp_end(&session);
}

static void low_order_boundary(void)
{
    struct stftp_hs hs, before;
    uint8_t e[32], psk[32] = { 0x42 }, prologue[] = "test";
    uint8_t dh[32], zero[32] = { 0 }, msg[48] = { 0 };
    uint8_t payload = 0, out[64];
    size_t plen = 123;

    memset(e, 0x44, sizeof e);
    crypto_x25519(dh, e, zero);
    p2_check("X25519 all-zero peer produces the all-zero DH boundary",
             !crypto_verify32(dh, zero));

    /* Responder preparation and msg2 writing must both reject the key without
     * changing the handshake or emitting a partial public-key message. */
    stftp_hs_init(&hs, 0, psk, prologue, sizeof prologue - 1);
    before = hs;
    p2_check("low-order peer key is rejected during preparation",
             stftp_hs_prepare(&hs, e) != 0 &&
             !memcmp(&hs, &before, sizeof hs));
    memset(out, 0xa5, sizeof out);
    p2_check("low-order peer key is rejected during msg2 writing",
             stftp_hs_write(&hs, e, &payload, 1, out) == 0 &&
             !memcmp(&hs, &before, sizeof hs) && out[0] == 0xa5 &&
             out[sizeof out - 1] == 0xa5);

    /* The initiator has the same explicit all-zero shared-secret check when
     * reading the responder's message.  Failure is transactional too. */
    stftp_hs_init(&hs, 1, psk, prologue, sizeof prologue - 1);
    memcpy(hs.e_priv, e, sizeof e);
    before = hs;
    p2_check("low-order peer key is rejected during message reading",
             stftp_hs_read(&hs, msg, sizeof msg, NULL, &plen) == -1 &&
             plen == 0 && !memcmp(&hs, &before, sizeof hs));
}

static void p2_boundaries(void)
{
    uint8_t bad[STFTP_P2_PAD], empty[STFTP_P2_PAD] = { 0 };
    uint8_t normal[STFTP_P2_PAD] = { 0 }, full[STFTP_P2_PAD];
    uint8_t dangling[STFTP_P2_PAD] = { 0 }, empty_value[STFTP_P2_PAD] = { 0 };
    uint8_t odd_fields[STFTP_P2_PAD] = { 0 };
    uint8_t longer[STFTP_P2_PAD + 1];
    static const uint8_t logical[] = "blksize\0" "1024\0";
    size_t i;

    memset(bad, 'A', sizeof bad);       /* no NUL terminator at all */
    memcpy(dangling, "foo\0", 4);
    memcpy(empty_value, "foo\0\0", 5);
    memcpy(odd_fields, "foo\0bar\0baz\0", 12);
    memcpy(normal, logical, sizeof logical - 1);
    for (i = 0; i < sizeof full; i += 4) {
        full[i] = 'a'; full[i + 1] = 0;
        full[i + 2] = 'b'; full[i + 3] = 0;
    }
    memset(longer, 'A', sizeof longer);

    p2_case("P2 rejects a missing terminating NUL", bad, sizeof bad, 0, 0);
    p2_case("P2 rejects a short wire payload", bad, sizeof bad - 1, 0, 0);
    p2_case("P2 rejects a long wire payload", longer, sizeof longer, 0, 0);
    p2_case("P2 rejects a dangling option name", dangling, sizeof dangling, 0, 0);
    p2_case("P2 rejects an empty option value", empty_value, sizeof empty_value, 0, 0);
    p2_case("P2 rejects an odd number of fields", odd_fields, sizeof odd_fields, 0, 0);
    p2_case("P2 accepts an empty padded value", empty, sizeof empty, 1, 0);
    p2_case("P2 accepts ordinary options", normal, sizeof normal, 1,
            sizeof logical - 1);
    p2_case("P2 accepts a full 128-byte logical value", full, sizeof full, 1,
            sizeof full);
    low_order_boundary();
}

int main(int argc, char **argv)
{
    struct stftp_key key = { .rd = true, .wr = true, .dir = "/", .max_size = 1 };
    struct stftp_keytab tab = { &key, 1 };
    uint8_t buf[2048], p1[STFTP_MAX_P1], p2[STFTP_MAX_P2], out[128];
    size_t n, m, p1n, p2n;
    const uint8_t *e;
    int op;

    if (load(argc > 1 ? argv[1] : "vectors.txt")) {
        perror("vectors.txt");
        return 2;
    }
    memcpy(key.kid, get("kid", NULL), 8);
    memcpy(key.psk, get("psk", NULL), 32);
    memcpy(rng[0], get("ec", NULL), 32);
    memcpy(rng[1], get("es", NULL), 32);
    stftp_test_rng = rng_fill;

    for (op = 1; op <= 2; op++) {
        struct stftp_hs c, s;
        struct stftp_session cs = { 0 }, ss = { 0 };
        char value[STFTP_MAX_VALUE], name[32];
        uint8_t got[MAXV];

        rngn = 0;
        e = get(op == 1 ? "p1_1" : "p1_2", &n);
        if (stftp_client_request(&c, key.kid, key.psk, op, e, n, value))
            return 2;
        sprintf(name, "request_%d", op);
        check(name, buf, frame_request(buf, op, value));

        if (!stftp_server_request(&s, &tab, op, value, p1, &p1n) ||
            p1n != n || memcmp(p1, e, n)) {
            puts("FAIL server_request payload");
            failed = 1;
            continue;
        }
        e = get(op == 1 ? "p2_1" : "p2_2", &m);
        if (stftp_server_reply(&s, e, m, value, &ss))
            return 2;
        sprintf(name, "oack_%d", op);
        check(name, buf, frame_oack(buf, value));
        if (stftp_client_finish(&c, value, p2, &p2n, &cs) || p2n != m ||
            memcmp(p2, e, m)) {
            puts("FAIL client_finish payload");
            failed = 1;
            continue;
        }
        if (op != 1)
            continue;

        /* Records: client to server and back, both directions open each other's */
        {
            static const uint8_t ack0[4] = { 0, 4, 0, 0 };
            static const uint8_t data1[] = { 0, 3, 0, 1, 'h','e','l','l','o',',',' ','w','o','r','l','d','\n' };
            uint8_t d65537[14] = { 0, 3, 0, 1, '0','1','2','3','4','5','6','7','8','9' };
            static const uint8_t ack65537[4] = { 0, 4, 0, 1 };
            uint8_t err[17] = { 0, 5, 0, 1 };
            int w;

            w = stftp_seal(&cs, ack0, 4, got, sizeof got);
            check("ack0", got, w);
            w = stftp_open(&ss, got, w, out, sizeof out);
            printf("%s ack0 opens at the server\n", w == 4 ? "PASS" : "FAIL");
            failed |= w != 4;

            w = stftp_seal(&ss, data1, sizeof data1, got, sizeof got);
            check("data1", got, w);
            w = stftp_open(&cs, got, w, out, sizeof out);
            printf("%s data1 opens at the client\n", w == (int)sizeof data1 ? "PASS" : "FAIL");
            failed |= w != (int)sizeof data1;

            unsigned int wi;

            for (wi = 0; wi < 2; wi++) {
                ss.tx_windows[wi].hi = 65530;
                cs.rx_windows[wi].hi = 65530;
                cs.tx_windows[wi].hi = 65530;
                ss.rx_windows[wi].hi = 65530;
            }
            w = stftp_seal(&ss, d65537, sizeof d65537, got, sizeof got);
            check("data65537", got, w);
            w = stftp_open(&cs, got, w, out, sizeof out);
            printf("%s data65537 opens across the wrap\n", w == (int)sizeof d65537 ? "PASS" : "FAIL");
            failed |= w != (int)sizeof d65537;

            w = stftp_seal(&cs, ack65537, 4, got, sizeof got);
            check("ack65537", got, w);

            memcpy(err + 4, "No such file", 13);
            w = stftp_seal(&ss, err, sizeof err, got, sizeof got);
            check("error1", got, w);
            w = stftp_open(&cs, got, w, out, sizeof out);
            printf("%s error1 opens at the client\n", w == (int)sizeof err ? "PASS" : "FAIL");
            failed |= w != (int)sizeof err;
        }
        stftp_end(&cs);
        stftp_end(&ss);
    }
    p2_boundaries();
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
