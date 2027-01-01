/*
 * Test client: sends one S-TFTP request and prints every datagram received
 * during 2.5 s.  Without "ack" it never proves possession of the session
 * keys, so it sees exactly what a replayer of a recorded request can see.
 *
 * usage: probe port keyfile rrq|wrq silent|ack|forge file [name value]...
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "stftp.h"

static double now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static size_t put(uint8_t *p, size_t off, const char *s)
{
    size_t n = strlen(s) + 1;

    if (off + n > STFTP_MAX_P1)
        exit(2);
    memcpy(p + off, s, n);
    return off + n;
}

int main(int argc, char **argv)
{
    uint8_t kid[8], psk[32], p1[STFTP_MAX_P1], p2[STFTP_MAX_P2];
    static uint8_t in[65536], first[65536];
    uint8_t req[1024], out[64];
    struct stftp_session s = { 0 };
    struct stftp_hs hs;
    struct sockaddr_in to = { .sin_family = AF_INET }, from;
    char value[STFTP_MAX_VALUE];
    size_t len, rlen = 0, p2len, i;
    uint16_t op;
    int fd, a, firstlen = 0, identical = 0, differ = 0;
    double end;
    struct timeval tv = { 0, 100000 };

    if (argc < 6 || stftp_load_client_key(argv[2], kid, psk))
        return 2;
    op = !strcmp(argv[3], "wrq") ? 2 : 1;
    len = put(p1, 0, argv[5]);
    len = put(p1, len, "octet");
    for (a = 6; a < argc; a++)
        len = put(p1, len, argv[a]);
    if (stftp_client_request(&hs, kid, psk, op, p1, len, value))
        return 2;

    req[rlen++] = 0;
    req[rlen++] = op;
    req[rlen++] = 0;                    /* empty filename */
    memcpy(req + rlen, "octet\0noisetftp", 16);
    rlen += 16;
    memcpy(req + rlen, value, strlen(value) + 1);
    rlen += strlen(value) + 1;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    to.sin_port = htons(atoi(argv[1]));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sendto(fd, req, rlen, 0, (void *)&to, sizeof to);

    for (end = now() + 2.5; now() < end;) {
        socklen_t sl = sizeof from;
        int n = recvfrom(fd, in, sizeof in, 0, (void *)&from, &sl);

        if (n < 4)
            continue;
        if (in[1] == 6) {
            if (n < 13 || memcmp(in + 2, "noisetftp", 10) || in[n - 1] ||
                stftp_client_finish(&hs, (char *)in + 12, p2, &p2len, &s))
                continue;
            printf("OACK len=%d options=", n);
            for (i = 0; i < p2len; i++)
                putchar(p2[i] ? p2[i] : ' ');
            putchar('\n');
            if (!strcmp(argv[4], "forge")) {
                /* ACK 0 and DATA 1, both clear and with a bogus tag */
                static const uint8_t ack[20] = { 0, 4, 0, 0 };
                static const uint8_t data[24] = { 0, 3, 0, 1 };

                sendto(fd, ack, 4, 0, (void *)&from, sl);
                sendto(fd, ack, sizeof ack, 0, (void *)&from, sl);
                sendto(fd, data, 8, 0, (void *)&from, sl);
                sendto(fd, data, sizeof data, 0, (void *)&from, sl);
            } else if (!strcmp(argv[4], "ack")) {
                static const uint8_t ack0[4] = { 0, 4, 0, 0 };
                int w = stftp_seal(&s, ack0, 4, out, sizeof out);

                sendto(fd, out, w, 0, (void *)&from, sl);
            }
        } else if (in[1] == 3) {
            if (!firstlen)
                memcpy(first, in, firstlen = n);
            else if (n == firstlen && !memcmp(first, in, n))
                identical++;
            else
                differ++;
        } else {
            printf("opcode=%d code=%d len=%d\n", in[1], in[3], n);
        }
    }
    if (firstlen)
        printf("DATA len=%d identical_retransmits=%d different=%d\n",
               firstlen, identical, differ);
    stftp_end(&s);
    return 0;
}
