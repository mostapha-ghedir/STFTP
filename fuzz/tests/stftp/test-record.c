/* Retransmission, nonce and key file checks. Built with -DSTFTP_TEST. */
#include "config.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "stftp.h"

static int failed;
static int sv[2];

static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failed |= !ok;
}

/* Send one record and return what went on the wire */
static int wire(struct stftp_session *s, int op, unsigned int block,
                char fill, uint8_t *out)
{
    uint8_t pkt[12] = { 0, op, block >> 8, block };
    int len = op == 4 ? 4 : 12;

    memset(pkt + 4, fill, 8);
    if (stftp_send(s, sv[0], pkt, len, NULL, 0) != len)
        return -1;
    return recv(sv[1], out, 64, 0);
}

static void session(struct stftp_session *s, unsigned int window)
{
    stftp_end(s);
    s->active = true;
    s->window = window;
}

static void retransmission(void)
{
    static struct stftp_session a, b;
    uint8_t first[4][64], again[64], plain[64];
    unsigned int blk, i;
    int n[4], same = 1, opened = 1, m;
    unsigned long before = stftp_seals;

    session(&a, 4);
    session(&b, 4);
    for (blk = 1; blk <= 70000; blk += 4) {     /* crosses the block wrap */
        for (i = 0; i < 4; i++) {
            n[i] = wire(&a, 3, blk + i, 'x', first[i]);
            opened &= stftp_open(&b, first[i], n[i], plain, 64) == 12;
        }
        for (i = 0; i < 4; i++) {               /* the window again, twice */
            m = wire(&a, 3, blk + i, 'x', again);
            same &= m == n[i] && !memcmp(again, first[i], m);
            m = wire(&a, 3, blk + i, 'x', again);
            same &= m == n[i] && !memcmp(again, first[i], m);
        }
    }
    check("DATA records open", opened);
    check("DATA retransmissions are byte-identical", same);
    check("one encryption per DATA block", stftp_seals - before == 70000);

    m = wire(&a, 3, 70000, 'y', again);
    check("changed buffer still sends the stored record",
          m == n[3] && !memcmp(again, first[3], m));
    check("block older than the window is refused",
          wire(&a, 3, 69990, 'x', again) == -1);

    /* A receiver may send ACK 1 before it ever sends ACK 0 */
    session(&a, 4);
    before = stftp_seals;
    m = wire(&a, 4, 1, 0, first[0]);
    n[0] = wire(&a, 4, 0, 0, first[1]);
    same = m == 20 && n[0] == 20 &&
        wire(&a, 4, 1, 0, again) == 20 && !memcmp(again, first[0], 20) &&
        wire(&a, 4, 0, 0, again) == 20 && !memcmp(again, first[1], 20);
    check("ACKs: late first use and stored repeats",
          same && stftp_seals - before == 2);

    before = stftp_seals;
    m = wire(&a, 5, 1, 'e', first[0]);
    n[0] = wire(&a, 5, 2, 'f', again);
    check("only one ERROR per session, encrypted once",
          m == 28 && n[0] == 28 && !memcmp(again, first[0], 28) &&
          stftp_seals - before == 1);
    stftp_end(&a);
    stftp_end(&b);
}

static void error_nonce(void)
{
    static struct stftp_session a, b;
    uint8_t e1[11] = { 0, 5, 0, 1, 'f', 'i', 'l', 'e', ' ', 'A', 0 };
    uint8_t e2[11] = { 0, 5, 0, 1, 'f', 'i', 'l', 'e', ' ', 'B', 0 };
    uint8_t w1[64], w2[64], plain[64];
    unsigned long before;

    /* Direct use of the record interface, without stftp_send() */
    session(&a, 1);
    session(&b, 1);
    before = stftp_seals;
    check("ERROR: first seal works", stftp_seal(&a, e1, 11, w1, sizeof w1) == 11 + STFTP_TAG);
    check("ERROR: a second, different ERROR is refused", stftp_seal(&a, e2, 11, w2, sizeof w2) == -1);
    check("ERROR: the same ERROR again is refused too", stftp_seal(&a, e1, 11, w2, sizeof w2) == -1);
    check("ERROR: exactly one AEAD call", stftp_seals - before == 1);
    check("ERROR: the sealed one opens", stftp_open(&b, w1, 11 + STFTP_TAG, plain, sizeof plain) == 11 &&
          !memcmp(plain, e1, 11));
    check("ERROR: DATA records are not affected", wire(&a, 3, 1, 'x', w2) > 0 && wire(&a, 3, 2, 'y', w2) > 0);
    /* A fresh session (new keys) may send its own ERROR */
    session(&a, 1);
    check("ERROR: a new session can seal one", stftp_seal(&a, e2, 11, w2, sizeof w2) == 11 + STFTP_TAG);
    stftp_end(&a);
    stftp_end(&b);
}

static void cache_bounds(void)
{
    static struct stftp_session a;
    uint8_t out[64], big[2048];
    uint8_t pkt[1500] = { 0, 3, 0, 1 };
    uint8_t ack[4] = { 0, 4, 0, 1 };
    int n;

    stftp_end(&a);
    a.active = true;
    a.window = STFTP_MAX_WINDOW;
    check("window of 64 accepted", !stftp_reserve(&a, 1428));
    stftp_end(&a);
    a.active = true;
    a.window = STFTP_MAX_WINDOW + 1;
    check("window of 65 refused", stftp_reserve(&a, 1428) == -1);
    stftp_end(&a);

    /* The first record fixes the slot size: a longer later record is refused, never overflows */
    a.active = true;
    a.window = 4;
    pkt[1] = 3; pkt[3] = 1;
    n = stftp_send(&a, sv[0], pkt, 100, NULL, 0);
    recv(sv[1], big, sizeof big, 0);
    check("first record sets the slot size", n == 100);
    pkt[3] = 2;
    check("a longer record than the slots is refused",
          stftp_send(&a, sv[0], pkt, 1400, NULL, 0) == -1);
    pkt[3] = 3;
    n = stftp_send(&a, sv[0], pkt, 100, NULL, 0);
    recv(sv[1], big, sizeof big, 0);
    check("shorter records still work", n == 100);
    stftp_end(&a);
    (void)out; (void)ack;
}

static void cache_api_bounds(void)
{
    static struct stftp_session a;
    uint8_t pkt[100] = { 0, 3, 0, 1 };
    uint8_t out[128];
    const uint8_t *first, *again;
    int n;

    stftp_end(&a);
    a.active = true;
    a.window = 1;
    first = stftp_sealed_record(&a, pkt, sizeof pkt, &n);
    check("direct sealed record accepted",
          first && n == (int)sizeof pkt + STFTP_TAG);

    /* The public structure is writable.  A window change must not make the
     * cache index or its eventual wipe use a different allocation size. */
    a.window = 64;
    pkt[3] = 2;
    check("window change after cache allocation is refused",
          stftp_sealed_record(&a, pkt, sizeof pkt, &n) == NULL);
    a.window = 1;
    pkt[3] = 1;
    again = stftp_sealed_record(&a, pkt, sizeof pkt, &n);
    check("cached record survives refused window change",
          first && again && n == (int)sizeof pkt + STFTP_TAG &&
          !memcmp(again, first, n));
    a.window = 64;
    stftp_end(&a);               /* regression: wipe the one-slot allocation */

    a.active = true;
    a.window = STFTP_MAX_WINDOW + 1;
    pkt[3] = 1;
    check("direct record refuses window above limit",
          stftp_sealed_record(&a, pkt, sizeof pkt, &n) == NULL);
    a.window = 1;
    check("oversized receive reservation is refused",
          stftp_reserve(&a, SIZE_MAX) == -1);
    check("seal length overflow is refused",
          stftp_seal(&a, pkt, INT_MAX, out, sizeof out) == -1);
    check("open negative length is refused",
          stftp_open(&a, pkt, INT_MIN, out, sizeof out) == -1);
    stftp_end(&a);
}

static void receive_replay(void)
{
    static struct stftp_session tx, rx;
    uint8_t p1[12] = { 0, 3, 0, 1, '1', '2', '3', '4', '5', '6', '7', '8' };
    uint8_t p2[12] = { 0, 3, 0, 2, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };
    uint8_t p3[12] = { 0, 3, 0, 3, 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p' };
    uint8_t error[8] = { 0, 5, 0, 1, 'e', 'r', 'r', 0 };
    uint8_t w1[64], w2[64], w3[64], we[64], bad[64], out[64];
    int n1, n2, n3, ne;

    stftp_end(&tx);
    stftp_end(&rx);
    tx.active = rx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);

    n1 = stftp_seal(&tx, p1, sizeof p1, w1, sizeof w1);
    n2 = stftp_seal(&tx, p2, sizeof p2, w2, sizeof w2);
    n3 = stftp_seal(&tx, p3, sizeof p3, w3, sizeof w3);
    check("receive: three records sealed", n1 == 28 && n2 == 28 && n3 == 28);

    memcpy(bad, w1, sizeof bad);
    bad[n1 - 1] ^= 1;
    check("receive: damaged record does not open", stftp_open(&rx, bad, n1, out, sizeof out) == -1);
    check("receive: out-of-order record opens", stftp_open(&rx, w2, n2, out, sizeof out) == 12);
    check("receive: earlier record still opens", stftp_open(&rx, w1, n1, out, sizeof out) == 12);
    check("receive: duplicate is rejected", stftp_open(&rx, w1, n1, out, sizeof out) == -1);
    check("receive: next record opens", stftp_open(&rx, w3, n3, out, sizeof out) == 12);
    check("receive: older duplicate is rejected", stftp_open(&rx, w2, n2, out, sizeof out) == -1);

    ne = stftp_seal(&tx, error, sizeof error, we, sizeof we);
    check("receive: ERROR sealed", ne == 24);
    check("receive: ERROR opens", stftp_open(&rx, we, ne, out, sizeof out) == 8);
    check("receive: repeated ERROR is rejected", stftp_open(&rx, we, ne, out, sizeof out) == -1);
    stftp_end(&tx);
    stftp_end(&rx);
}

static int load(const char *size)
{
    static const char path[] = "test-record.keys";
    struct stftp_keytab t;
    FILE *f;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600), rv;

    if (fd < 0 || !(f = fdopen(fd, "w")))
        return -2;
    fprintf(f, "0102030405060708 %064d rw /srv %s\n", 0, size);
    fclose(f);
    rv = stftp_load_keys(path, &t);
    if (!rv)
        stftp_free_keys(&t);
    unlink(path);
    return rv;
}

int main(void)
{
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv))
        return 2;
    retransmission();
    receive_replay();
    cache_bounds();
    cache_api_bounds();
    error_nonce();
    check("max_size 100 accepted", !load("100"));
    check("max_size -1 rejected", load("-1") == -1);
    check("max_size +1 rejected", load("+1") == -1);
    check("max_size overflow rejected", load("99999999999999999999") == -1);
    check("max_size trailing junk rejected", load("10k") == -1);
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
