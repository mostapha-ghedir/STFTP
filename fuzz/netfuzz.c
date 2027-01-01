/*
 * Network fuzzer: sends mutated and structured NoiseTFTP requests to a running
 * tftpd. It holds a valid key, so fuzzed option strings are decrypted by the
 * server and reach its option parser; it can also finish the handshake and
 * send damaged records. The server (built with ASan/UBSan) must survive.
 * usage: netfuzz PORT KEYFILE SEED ITERATIONS
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/time.h>
#include "stftp.h"

static uint64_t st;
static uint32_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st >> 16; }
#define PICK(a) ((a)[rnd() % (sizeof (a) / sizeof *(a))])

static const char *names[] = { "a", "exists", "missing", "../etc/passwd", "sub/../exists", "", "/abs/path",
    "x\x01\xff", "dir/", ".", "..", "exists/", "a//b", "-", "CON", "\xc3\xa9" };
static const char *modes[] = { "octet", "netascii", "mail", "OCTET", "", "binary" };
static const char *opts[] = { "blksize", "tsize", "timeout", "windowsize", "rollover", "utimeout",
    "BLKSIZE", "multicast", "noisetftp", "", "blksize2", "tsize " };
static const char *vals[] = { "0", "1", "7", "8", "512", "1428", "65464", "65465", "65535", "65536", "4294967296",
    "-1", "99999999999999999999", "abc", "", "0x10", "1e9", " 5", "5 ", "+3", "00000000000000000000000000512" };

static size_t put(uint8_t *p, size_t off, const char *s, size_t max)
{
    size_t n = strlen(s) + 1;

    if (off + n > max)
        return off;
    memcpy(p + off, s, n);
    return off + n;
}

static size_t build_p1(uint8_t *p)
{
    size_t n = 0, i, cnt = rnd() % 7;
    char rs[40];

    n = put(p, n, PICK(names), STFTP_MAX_P1);
    if (rnd() % 12 == 0) {                      /* very long name */
        memset(rs, 'n', sizeof rs - 1); rs[sizeof rs - 1] = 0;
        n = n ? n - 1 : 0;
        for (i = 0; i < 7; i++) n = put(p, n, rs, STFTP_MAX_P1) - (i < 6);
    }
    n = put(p, n, PICK(modes), STFTP_MAX_P1);
    for (i = 0; i < cnt; i++) {
        n = put(p, n, PICK(opts), STFTP_MAX_P1);
        n = put(p, n, rnd() % 6 ? PICK(vals) : (snprintf(rs, sizeof rs, "%u", rnd()), rs), STFTP_MAX_P1);
    }
    if (rnd() % 10 == 0 && n > 1) n--;          /* missing final NUL */
    if (rnd() % 15 == 0 && n + 3 < STFTP_MAX_P1) { p[n++] = 0; p[n++] = 0; }
    if (rnd() % 15 == 0) for (i = 0; i < n; i++) if (rnd() % 20 == 0) p[i] = rnd();
    return n;
}

static int drain(int fd, uint8_t *buf, size_t sz, struct sockaddr_in *from, int ms, int *got)
{
    struct timeval tv = { 0, ms * 1000 };
    int n, last = 0;

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    *got = 0;
    for (;;) {
        socklen_t sl = sizeof *from;
        n = recvfrom(fd, buf, sz, 0, (void *)from, &sl);
        if (n < 0)
            return last;
        (*got)++;
        last = n;
        if (n >= 9 && buf[1] == 6)
            return n;
    }
}

int main(int argc, char **argv)
{
    uint8_t kid[8], psk[32], p1[STFTP_MAX_P1 + 1], in[70000], req[2048];
    struct sockaddr_in to = { .sin_family = AF_INET }, from;
    unsigned long it, iters, oack = 0, other = 0, silent = 0, proofs = 0;
    int fd = -1;

    if (argc < 5 || stftp_load_client_key(argv[2], kid, psk))
        return 2;
    st = strtoull(argv[3], 0, 10) * 2654435761u + 88172645463325252ull;
    iters = strtoul(argv[4], 0, 10);
    to.sin_port = htons(atoi(argv[1]));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for (it = 0; it < iters; it++) {
        int kind = rnd() % 10, got, n;
        size_t rl = 0, i;
        uint16_t op = 1 + rnd() % 2;
        struct stftp_hs hs;
        char value[STFTP_MAX_VALUE];
        int valid = 0;

        if (fd < 0 || rnd() % 4 == 0) {
            if (fd >= 0) close(fd);
            fd = socket(AF_INET, SOCK_DGRAM, 0);
        }
        if (kind == 0) {                        /* raw garbage */
            rl = rnd() % 600;
            for (i = 0; i < rl; i++) req[i] = rnd();
            if (rl > 1) { req[0] = 0; req[1] = 1 + rnd() % 8; }
        } else if (kind == 9) {                 /* oversize */
            rl = 600 + rnd() % 1400;
            for (i = 0; i < rl; i++) req[i] = rnd();
            req[0] = 0; req[1] = op;
        } else {
            size_t pl = build_p1(p1);
            if (stftp_client_request(&hs, kid, psk, op, p1, pl, value))
                continue;
            valid = 1;
            req[rl++] = 0; req[rl++] = op;
            if (rnd() % 8 == 0) rl = put(req, rl, PICK(names), sizeof req); else req[rl++] = 0;
            rl = put(req, rl, rnd() % 8 ? "octet" : PICK(modes), sizeof req);
            if (rnd() % 8 == 0) { rl = put(req, rl, "blksize", sizeof req); rl = put(req, rl, PICK(vals), sizeof req); }
            rl = put(req, rl, rnd() % 20 ? "noisetftp" : PICK(opts), sizeof req);
            rl = put(req, rl, value, sizeof req);
            if (kind == 8 || rnd() % 10 == 0) {                 /* damage the datagram */
                int flips = 1 + rnd() % 4;
                while (flips--) req[rnd() % rl] ^= 1 << (rnd() % 8);
                if (rnd() % 3 == 0) rl = 2 + rnd() % rl;
                valid = 0;
            }
        }
        sendto(fd, req, rl, 0, (void *)&to, sizeof to);
        n = drain(fd, in, sizeof in, &from, 25, &got);
        if (!got) { silent++; continue; }
        if (n >= 9 && in[1] == 6 && valid) {
            struct stftp_session s = { 0 };
            uint8_t p2[STFTP_MAX_P2];
            size_t p2n;

            oack++;
            if (!memcmp(in + 2, "noisetftp", 10) && !in[n - 1] &&
                !stftp_client_finish(&hs, (char *)in + 12, p2, &p2n, &s) && rnd() % 4) {
                uint8_t pkt[1500], w[1600];
                int k, bursts = 1 + rnd() % 4;

                proofs++;
                while (bursts--) {
                    static const uint8_t ack0[4] = { 0, 4, 0, 0 };
                    size_t len;

                    if (op == 1) { memcpy(pkt, ack0, 4); len = 4; }
                    else {
                        len = 4 + rnd() % 600;
                        pkt[0] = 0; pkt[1] = 3; pkt[2] = 0; pkt[3] = 1;
                        for (i = 4; i < len; i++) pkt[i] = rnd();
                    }
                    if (rnd() % 3 == 0) { pkt[2] = rnd(); pkt[3] = rnd(); }
                    k = stftp_seal(&s, pkt, len, w, sizeof w);
                    if (k > 0) {
                        if (rnd() % 3 == 0) w[rnd() % k] ^= 1 << (rnd() % 8);
                        sendto(fd, w, k, 0, (void *)&from, sizeof from);
                    }
                    for (i = 0, k = rnd() % 3; (int)i < k; i++) {      /* garbage into the session */
                        size_t gl = rnd() % 300;
                        uint8_t g[300];
                        size_t j;
                        for (j = 0; j < gl; j++) g[j] = rnd();
                        if (gl > 3) { g[0] = 0; g[1] = 3 + rnd() % 3; }
                        sendto(fd, g, gl, 0, (void *)&from, sizeof from);
                    }
                    drain(fd, in, sizeof in, &from, 15, &got);
                }
            }
            stftp_end(&s);
        } else {
            other++;
        }
    }
    printf("iterations=%lu oack=%lu proofs=%lu other_replies=%lu silent=%lu\n", iters, oack, proofs, other, silent);
    return 0;
}
