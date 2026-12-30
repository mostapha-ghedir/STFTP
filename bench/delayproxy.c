/* Constant one-way delay for TFTP over loopback. A new downstream and upstream
 * port per client, so the TFTP transfer-ID change is preserved. No loss, no
 * bandwidth limit, no reordering.  usage: delayproxy LISTEN SERVER_PORT DELAY_US */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define MS 256
#define QN 8192
#define PSZ 2048
struct sess { int used, up, down; struct sockaddr_in cli, srv; int64_t last; unsigned gen; } S[MS];
struct pkt { int64_t due; int s, dir, len; unsigned gen; struct sockaddr_in to; char d[PSZ]; } Q[QN];
static int64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000LL + t.tv_nsec; }
static int sock(int port) {
    int f = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), b = 4 << 20;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    setsockopt(f, SOL_SOCKET, SO_RCVBUF, &b, sizeof b);
    if (f < 0 || bind(f, (void *)&a, sizeof a)) { perror("bind"); exit(1); }
    return f;
}
static unsigned head, tail; static int64_t D;
static void push(int s, int dir, const char *d, int n, struct sockaddr_in to) {
    if (tail - head == QN) { fprintf(stderr, "queue full\n"); exit(1); }
    struct pkt *p = &Q[tail++ % QN];
    p->due = now() + D; p->s = s; p->dir = dir; p->len = n; p->gen = S[s].gen; p->to = to; memcpy(p->d, d, n);
}
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    int lf = sock(atoi(argv[1])), sport = atoi(argv[2]); D = atoll(argv[3]) * 1000;
    char buf[PSZ + 1];
    for (;;) {
        struct pollfd fd[1 + 2 * MS]; int who[1 + 2 * MS], n = 1;
        fd[0] = (struct pollfd){ lf, POLLIN, 0 };
        int64_t t = now();
        for (int i = 0; i < MS; i++) if (S[i].used) {
            if (t - S[i].last > 60000000000LL) { close(S[i].up); close(S[i].down); S[i].used = 0; continue; }
            who[n] = i * 2; fd[n++] = (struct pollfd){ S[i].up, POLLIN, 0 };
            who[n] = i * 2 + 1; fd[n++] = (struct pollfd){ S[i].down, POLLIN, 0 };
        }
        int64_t w = head == tail ? 1000000000LL : Q[head % QN].due - t; if (w < 0) w = 0;
        struct timespec ts = { w / 1000000000LL, w % 1000000000LL };
        ppoll(fd, n, &ts, NULL);
        for (int k = 0; k < n; k++) {
            if (!(fd[k].revents & POLLIN)) continue;
            struct sockaddr_in from; socklen_t fl = sizeof from; int r;
            while ((r = recvfrom(fd[k].fd, buf, sizeof buf, 0, (void *)&from, &fl)) >= 0) {
                if (r > PSZ) { fprintf(stderr, "packet too big\n"); exit(1); }
                if (k == 0) {                                   /* request on the listening port */
                    int i, j = -1;
                    for (i = 0; i < MS; i++) if (S[i].used && S[i].cli.sin_port == from.sin_port) break;
                    if (i == MS) {
                        for (j = 0; j < MS && S[j].used; j++);
                        if (j == MS) { fprintf(stderr, "no slot\n"); exit(1); }
                        i = j; S[i].used = 1; S[i].gen++; S[i].cli = from; S[i].up = sock(0); S[i].down = sock(0);
                        S[i].srv = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(sport), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
                    }
                    S[i].last = now(); push(i, 0, buf, r, S[i].srv);
                } else {
                    int i = who[k] / 2, dir = who[k] & 1; S[i].last = now();
                    if (dir == 0) { S[i].srv = from; push(i, 1, buf, r, S[i].cli); }
                    else push(i, 0, buf, r, S[i].srv);
                }
            }
        }
        t = now();
        while (head != tail && Q[head % QN].due <= t) {
            struct pkt *p = &Q[head++ % QN];
            if (S[p->s].used && S[p->s].gen == p->gen)
                sendto(p->dir ? S[p->s].down : S[p->s].up, p->d, p->len, 0, (void *)&p->to, sizeof p->to);
        }
    }
}
