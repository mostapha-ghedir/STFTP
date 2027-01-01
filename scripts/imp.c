/* UDP impairment relay for TFTP over loopback: seeded random loss, duplication and
 * reordering on every datagram in both directions, constant base delay, and an
 * optional targeted drop of the first copy of DATA/ACK around the 16-bit block wrap.
 * Each server transfer port gets its own client-facing port, so TID checks are kept.
 * usage: imp LISTEN SERVER_PORT DELAY_US LOSS% DUP% REORDER% SEED [wrapdrop]
 * A reordered datagram is held for an extra REORDER_EXTRA_US (3000). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define MS 512
#define NT 6
#define QN 2048
#define PSZ 9000
#define EXTRA 3000000LL
struct sess { int used, up, nt, down[NT]; uint16_t tid[NT]; struct sockaddr_in cli; int64_t last; unsigned gen; } S[MS];
struct pkt { int used; int64_t due; uint64_t ord; int s, fd, len; unsigned gen; struct sockaddr_in to; char d[PSZ]; } Q[QN];
static int64_t D; static double PL, PD, PR; static uint64_t ord; static int wrapdrop;
static unsigned long n_in, n_loss, n_dup, n_reord, n_wrap, n_full;
static unsigned char seenwrap[2][6][5];
static volatile sig_atomic_t stop;
static void onsig(int s) { (void)s; stop = 1; }
static int64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000LL + t.tv_nsec; }
static int sock(int port) {
    int f = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), b = 4 << 20;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    setsockopt(f, SOL_SOCKET, SO_RCVBUF, &b, sizeof b);
    if (f < 0 || bind(f, (void *)&a, sizeof a)) { perror("bind"); exit(1); }
    return f;
}
static void enqueue(int s, int fd, const char *d, int n, struct sockaddr_in to, int64_t due) {
    for (int i = 0; i < QN; i++) if (!Q[i].used) {
        struct pkt *p = &Q[i]; p->used = 1; p->due = due; p->ord = ord++; p->s = s; p->fd = fd; p->len = n;
        p->gen = S[s].gen; p->to = to; memcpy(p->d, d, n); return;
    }
    n_full++;
}
static void push(int s, int fd, int dir, const char *d, int n, struct sockaddr_in to) {
    n_in++;
    if (wrapdrop && n >= 4) {
        unsigned op = (unsigned char)d[1], blk = (unsigned char)d[2] << 8 | (unsigned char)d[3];
        static const unsigned B[5] = { 65534, 65535, 0, 1, 2 };
        static int crossed;
        if (blk == 65535) crossed = 1;
        if (crossed && (op == 3 || op == 4)) for (int i = 0; i < 5; i++)
            if (blk == B[i] && !seenwrap[dir][op][i]) { seenwrap[dir][op][i] = 1; n_wrap++; return; }
    }
    if (drand48() < PL) { n_loss++; return; }
    int64_t due = now() + D;
    if (drand48() < PR) { n_reord++; due += EXTRA; }
    enqueue(s, fd, d, n, to, due);
    if (drand48() < PD) { n_dup++; enqueue(s, fd, d, n, to, due + 200000); }
}
int main(int argc, char **argv) {
    if (argc < 8) return 2;
    int lf = sock(atoi(argv[1])), sport = atoi(argv[2]); D = atoll(argv[3]) * 1000;
    PL = atof(argv[4]) / 100; PD = atof(argv[5]) / 100; PR = atof(argv[6]) / 100; srand48(atol(argv[7]));
    wrapdrop = argc > 8;
    signal(SIGTERM, onsig);
    struct sockaddr_in srv = { .sin_family = AF_INET, .sin_port = htons(sport), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    static char buf[PSZ + 1];
    static struct pollfd fd[1 + MS * (1 + NT)]; static int who[1 + MS * (1 + NT)];
    while (!stop) {
        int n = 1; fd[0] = (struct pollfd){ lf, POLLIN, 0 };
        int64_t t = now(), w = 200000000LL;
        for (int i = 0; i < MS; i++) if (S[i].used) {
            if (t - S[i].last > 40000000000LL) { close(S[i].up); for (int k = 0; k < S[i].nt; k++) close(S[i].down[k]); S[i].used = 0; continue; }
            who[n] = i * (NT + 1); fd[n++] = (struct pollfd){ S[i].up, POLLIN, 0 };
            for (int k = 0; k < S[i].nt; k++) { who[n] = i * (NT + 1) + 1 + k; fd[n++] = (struct pollfd){ S[i].down[k], POLLIN, 0 }; }
        }
        for (int i = 0; i < QN; i++) if (Q[i].used && Q[i].due - t < w) w = Q[i].due - t;
        if (w < 0) w = 0;
        struct timespec ts = { w / 1000000000LL, w % 1000000000LL };
        if (ppoll(fd, n, &ts, NULL) < 0) continue;
        for (int k = 0; k < n; k++) {
            if (!(fd[k].revents & POLLIN)) continue;
            struct sockaddr_in from; socklen_t fl = sizeof from; int r;
            while ((r = recvfrom(fd[k].fd, buf, sizeof buf, 0, (void *)&from, &fl)) >= 0) {
                if (r > PSZ) continue;
                if (k == 0) {
                    int i, j;
                    for (i = 0; i < MS; i++) if (S[i].used && S[i].cli.sin_port == from.sin_port) break;
                    if (i == MS) {
                        for (j = 0; j < MS && S[j].used; j++);
                        if (j == MS) continue;
                        i = j; S[i].used = 1; S[i].gen++; S[i].cli = from; S[i].nt = 0; S[i].up = sock(0);
                    }
                    S[i].last = now(); push(i, S[i].up, 0, buf, r, srv);
                } else {
                    int i = who[k] / (NT + 1), x = who[k] % (NT + 1); S[i].last = now();
                    if (x == 0) {                            /* from the server: pick the port for this TID */
                        int m; for (m = 0; m < S[i].nt && S[i].tid[m] != from.sin_port; m++);
                        if (m == S[i].nt) { if (m == NT) continue; S[i].tid[m] = from.sin_port; S[i].down[m] = sock(0); S[i].nt++; }
                        push(i, S[i].down[m], 1, buf, r, S[i].cli);
                    } else {                                 /* from the client to TID x-1 */
                        struct sockaddr_in to = srv; to.sin_port = S[i].tid[x - 1];
                        push(i, S[i].up, 0, buf, r, to);
                    }
                }
            }
        }
        t = now();
        for (;;) {
            int m = -1;
            for (int i = 0; i < QN; i++) if (Q[i].used && Q[i].due <= t && (m < 0 || Q[i].due < Q[m].due || (Q[i].due == Q[m].due && Q[i].ord < Q[m].ord))) m = i;
            if (m < 0) break;
            struct pkt *p = &Q[m];
            if (S[p->s].used && S[p->s].gen == p->gen) sendto(p->fd, p->d, p->len, 0, (void *)&p->to, sizeof p->to);
            p->used = 0;
        }
    }
    fprintf(stderr, "in=%lu loss=%lu dup=%lu reorder=%lu wrapdrop=%lu queuefull=%lu\n", n_in, n_loss, n_dup, n_reord, n_wrap, n_full);
    return 0;
}
