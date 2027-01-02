/* One harness, two protections: NoiseTFTP library vs DTLS 1.3 (wolfSSL), same lockstep TFTP read over UDP.
 * usage: cmp server PROTO PORT SIZE BLK SESSIONS
 *        cmp client PROTO PORT SIZE BLK SESSIONS        PROTO = noise | dtls | dtls-nocookie  (loopback only) */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include "stftp.h"

#define SUITE "TLS13-CHACHA20-POLY1305-SHA256"
static const uint8_t KID[8] = "client01", PSK[32] = "0123456789abcdef0123456789abcde";
static int fd, noise, cookie, is_server;
static struct sockaddr_in peer;   /* server side: the socket stays unconnected so a following request is never refused */
static long tx_n, tx_b, rx_n, rx_b;
static WOLFSSL *ssl;
static struct stftp_session S;

static void die(const char *m) { fprintf(stderr, "cmp: %s failed\n", m); exit(1); }
int cmp_seed(unsigned char *o, unsigned int n) { return getrandom(o, n, 0) == (ssize_t)n ? 0 : -1; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static double cpu(void) { struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static void udp_send(const void *p, int n) { if ((is_server ? sendto(fd, p, n, 0, (void *)&peer, sizeof peer) : send(fd, p, n, 0)) != n) die("send"); tx_n++; tx_b += n; }
static int udp_recv(void *p, int n) { int r = recv(fd, p, n, 0); if (r >= 0) { rx_n++; rx_b += r; } return r; }

static int io_send(WOLFSSL *s, char *b, int n, void *c) { (void)s; (void)c; udp_send(b, n); return n; }
static int io_recv(WOLFSSL *s, char *b, int n, void *c) { (void)s; (void)c; int r = udp_recv(b, n); return r < 0 ? WOLFSSL_CBIO_ERR_WANT_READ : r; }
static unsigned int psk_client(WOLFSSL *s, const char *hint, char *id, unsigned int idmax, unsigned char *key, unsigned int kmax, const char **suite)
{ (void)s; (void)hint; snprintf(id, idmax, "client01"); if (kmax < 32) return 0; memcpy(key, PSK, 32); *suite = SUITE; return 32; }
static unsigned int psk_server(WOLFSSL *s, const char *id, unsigned char *key, unsigned int kmax, const char **suite)
{ (void)s; if (strcmp(id, "client01") || kmax < 32) return 0; memcpy(key, PSK, 32); *suite = SUITE; return 32; }

/* application datagrams, protected by whichever layer is selected */
static void app_send(const uint8_t *p, int n)
{
    if (!noise) { if (wolfSSL_write(ssl, p, n) != n) die("wolfSSL_write"); return; }
    if (p[1] == 3 || p[1] == 4) {
        int len; const uint8_t *r = stftp_sealed_record(&S, p, n, &len);
        if (!r) die("seal");
        udp_send(r, len);
    } else
        udp_send(p, n);                 /* RRQ and OACK carry the handshake */
}
static int app_recv(uint8_t *p, int n, int handshake)
{
    static uint8_t in[65536];
    if (!noise) { int r = wolfSSL_read(ssl, p, n); if (r <= 0) { fprintf(stderr, "read r=%d err=%d\n", r, wolfSSL_get_error(ssl, r)); die("wolfSSL_read"); } return r; }
    int r = udp_recv(in, sizeof in);
    if (r < 0) die("recv");
    if (handshake) { memcpy(p, in, r); return r; }
    r = stftp_open(&S, in, r, p, n);
    if (r < 0) die("open");
    return r;
}

static int put_ack(uint8_t *p, unsigned b) { p[0] = 0; p[1] = 4; p[2] = b >> 8; p[3] = b; return 4; }

static void server_session(WOLFSSL_CTX *ctx, long size, int blk)
{
    static uint8_t pkt[65536], out[65536];
    socklen_t fl = sizeof peer;
    if (recvfrom(fd, pkt, sizeof pkt, MSG_PEEK, (void *)&peer, &fl) < 0) die("peek");
    if (noise) {
        static struct stftp_key key; static struct stftp_keytab tab = { &key, 1 };
        struct stftp_hs hs; uint8_t p1[STFTP_MAX_P1]; size_t p1len; char value[STFTP_MAX_VALUE]; uint8_t opts[64];
        memcpy(key.kid, KID, 8); memcpy(key.psk, PSK, 32);
        int r = app_recv(pkt, sizeof pkt - 1, 1);
        pkt[r] = 0;
        const char *v = (char *)pkt + 2 + sizeof "\0octet\0noisetftp";
        if (!stftp_server_request(&hs, &tab, 1, v, p1, &p1len) || stftp_server_prepare(&hs)) die("server_request");
        int ol = sprintf((char *)opts, "blksize%c%d", 0, blk) + 1;
        if (stftp_server_reply(&hs, opts, ol, value, &S) || stftp_reserve(&S, blk)) die("server_reply");
        int n = 2; out[0] = 0; out[1] = 6;
        memcpy(out + n, "noisetftp", 10); n += 10;
        memcpy(out + n, value, strlen(value) + 1); n += strlen(value) + 1;
        app_send(out, n);
    } else {
        ssl = wolfSSL_new(ctx); if (!ssl) die("new");
        wolfSSL_dtls_set_using_nonblock(ssl, 0);
        if (!cookie) wolfSSL_disable_hrr_cookie(ssl); else if (wolfSSL_send_hrr_cookie(ssl, NULL, 0) != WOLFSSL_SUCCESS) die("cookie");
        if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) die("accept");
        app_recv(pkt, sizeof pkt, 0);                                    /* RRQ */
        int n = 2; out[0] = 0; out[1] = 6; n += sprintf((char *)out + 2, "blksize%c%d", 0, blk) + 1;
        app_send(out, n);
    }
    app_recv(pkt, sizeof pkt, 0);                                        /* ACK 0 */
    long left = size, off = 0; unsigned block = 1; int len;
    do {
        len = left < blk ? (int)left : blk;
        out[0] = 0; out[1] = 3; out[2] = block >> 8; out[3] = block;
        for (int i = 0; i < len; i++) out[4 + i] = (uint8_t)((off + i) * 7);
        app_send(out, len + 4);
        app_recv(pkt, sizeof pkt, 0);
        if (pkt[1] != 4 || ((pkt[2] << 8) | pkt[3]) != (block & 0xffff)) die("ack");
        left -= len; off += len; block++;
    } while (len == blk);
    if (noise) stftp_end(&S); else { wolfSSL_free(ssl); ssl = NULL; }
}

static void client_session(WOLFSSL_CTX *ctx, long size, int blk, double *first)
{
    static uint8_t pkt[65536], out[1024];
    double t0 = now();
    if (noise) {
        struct stftp_hs hs; char value[STFTP_MAX_VALUE]; uint8_t p1[128], p2[STFTP_P2_PAD]; size_t p2len;
        int pl = sprintf((char *)p1, "bench.bin%coctet%cblksize%c%d", 0, 0, 0, blk) + 1;
        if (stftp_client_request(&hs, KID, PSK, 1, p1, pl, value)) die("client_request");
        static const char outer[] = "\0octet\0noisetftp";
        int n = 2; out[0] = 0; out[1] = 1;
        memcpy(out + n, outer, sizeof outer); n += sizeof outer;
        memcpy(out + n, value, strlen(value) + 1); n += strlen(value) + 1;
        app_send(out, n);
        int r = app_recv(pkt, sizeof pkt - 1, 1); pkt[r] = 0;
        if (stftp_client_finish(&hs, (char *)pkt + 12, p2, &p2len, &S) || stftp_reserve(&S, blk)) die("client_finish");
    } else {
        ssl = wolfSSL_new(ctx); if (!ssl) die("new");
        int groups[] = { WOLFSSL_ECC_X25519 };
        if (wolfSSL_set_groups(ssl, groups, 1) != WOLFSSL_SUCCESS || wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519) != WOLFSSL_SUCCESS) die("groups");
        if (wolfSSL_connect(ssl) != WOLFSSL_SUCCESS) die("connect");
        if (getenv("CMPINFO")) fprintf(stderr, "negotiated: %s %s group=%s\n", wolfSSL_get_version(ssl), wolfSSL_get_cipher_name(ssl), wolfSSL_get_curve_name(ssl));
        int n = 2; out[0] = 0; out[1] = 1; n += sprintf((char *)out + 2, "bench.bin%coctet%cblksize%c%d", 0, 0, 0, blk) + 1;
        app_send(out, n);
        app_recv(pkt, sizeof pkt, 0);                                    /* OACK */
    }
    app_send(out, put_ack(out, 0));
    long got = 0; unsigned block = 1; int len;
    do {
        int r = app_recv(pkt, sizeof pkt, 0);
        if (r < 4 || pkt[1] != 3) die("data");
        if (block == 1) *first = now() - t0;
        len = r - 4;
        for (int i = 0; i < len; i++) if (pkt[4 + i] != (uint8_t)((got + i) * 7)) die("integrity");
        got += len;
        app_send(out, put_ack(out, block++));
    } while (len == blk);
    if (got != size) die("size");
    if (noise) stftp_end(&S); else { wolfSSL_free(ssl); ssl = NULL; }
}

static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }

int main(int argc, char **argv)
{
    if (argc != 7) { fprintf(stderr, "usage: cmp server|client noise|dtls|dtls-nocookie PORT SIZE BLK SESSIONS\n"); return 2; }
    int server = !strcmp(argv[1], "server"), port = atoi(argv[3]), blk = atoi(argv[5]), count = atoi(argv[6]);
    long size = atol(argv[4]);
    noise = !strcmp(argv[2], "noise"); cookie = !strcmp(argv[2], "dtls");
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval tv = { 10, 0 };
    WOLFSSL_CTX *ctx = NULL;
    if (!noise) {
        wolfSSL_Init();
        ctx = wolfSSL_CTX_new(server ? wolfDTLSv1_3_server_method() : wolfDTLSv1_3_client_method());
        if (!ctx || wolfSSL_CTX_set_cipher_list(ctx, SUITE) != WOLFSSL_SUCCESS) die("ctx");
        if (server) wolfSSL_CTX_set_psk_server_tls13_callback(ctx, psk_server);
        else wolfSSL_CTX_set_psk_client_tls13_callback(ctx, psk_client);
        wolfSSL_CTX_SetIORecv(ctx, io_recv); wolfSSL_CTX_SetIOSend(ctx, io_send);
    }
    is_server = server;
    if (server) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (bind(fd, (void *)&a, sizeof a)) die("bind");
        for (int i = 0; i < count; i++) server_session(ctx, size, blk);
        return 0;
    }
    double *first = calloc(count, sizeof *first), *total = calloc(count, sizeof *total), c0 = cpu();
    for (int i = 0; i < count; i++) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (connect(fd, (void *)&a, sizeof a)) die("connect");
        double t = now();
        client_session(ctx, size, blk, &first[i]);
        total[i] = now() - t;
        close(fd);
    }
    double used = cpu() - c0;
    qsort(first, count, sizeof *first, cmpd); qsort(total, count, sizeof *total, cmpd);
    printf("%s size=%ld blk=%d n=%d first_ms=%.3f total_ms=%.3f cpu_ms=%.3f tx_dgrams=%ld tx_bytes=%ld rx_dgrams=%ld rx_bytes=%ld\n",
           argv[2], size, blk, count, first[count / 2], total[count / 2], used / count,
           tx_n / count, tx_b / count, rx_n / count, rx_b / count);
    return 0;
}
