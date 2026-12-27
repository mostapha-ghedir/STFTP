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
    memcpy(o + n, "octet\0stftp\0", 12); n += 12;
    memcpy(o + n, value, l);
    return n + l;
}

static size_t frame_oack(uint8_t *o, const char *value)
{
    size_t l = strlen(value) + 1;

    memcpy(o, "\0\6stftp\0", 8);
    memcpy(o + 8, value, l);
    return 8 + l;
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

            ss.tx_hi = 65530; cs.rx_hi = 65530; cs.tx_hi = 65530; ss.rx_hi = 65530;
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
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
