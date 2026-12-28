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
#include "crypto/monocypher.h"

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

static void cache_opcode_independence(void)
{
    static struct stftp_session a;
    uint8_t first_pkt[12] = { 0, 3, 0, 1 };
    uint8_t long_pkt[1500] = { 0, 3, 0, 5 };
    uint8_t ack[4] = { 0, 4, 0, 1 };
    uint8_t saved[64], saved_ack[64];
    const uint8_t *first, *again, *ack_first, *ack_again;
    int n, saved_n, ack_n;

    stftp_end(&a);
    a.active = true;
    a.window = 4;
    first = stftp_sealed_record(&a, first_pkt, sizeof first_pkt, &n);
    check("cache: initial DATA record cached", first && n == 28);
    if (!first)
        return;
    saved_n = n;
    memcpy(saved, first, (size_t)n);

    check("cache: oversized replacement is refused",
          stftp_sealed_record(&a, long_pkt, sizeof long_pkt, &n) == NULL);
    again = stftp_sealed_record(&a, first_pkt, sizeof first_pkt, &n);
    check("cache: oversized attempt preserves old record",
          again && n == saved_n && !memcmp(again, saved, (size_t)n));

    ack_first = stftp_sealed_record(&a, ack, sizeof ack, &n);
    check("cache: ACK has an independent same-block record",
          ack_first && n == 20);
    if (!ack_first) {
        stftp_end(&a);
        return;
    }
    ack_n = n;
    memcpy(saved_ack, ack_first, (size_t)n);
    ack_again = stftp_sealed_record(&a, ack, sizeof ack, &n);
    check("cache: ACK retransmission is byte-identical",
          ack_again && n == ack_n &&
          !memcmp(ack_again, saved_ack, (size_t)n));
    again = stftp_sealed_record(&a, first_pkt, sizeof first_pkt, &n);
    check("cache: ACK does not disturb DATA retransmission",
          again && n == saved_n && !memcmp(again, saved, (size_t)n));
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

static void receive_window_boundary(void)
{
    static struct stftp_session tx, rx;
    uint8_t packets[65][12], wires[65][28], out[64], damaged[28];
    int lens[65], i;

    stftp_end(&tx);
    stftp_end(&rx);
    tx.active = rx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    for (i = 0; i < 65; i++) {
        memset(packets[i], 'a' + i, sizeof packets[i]);
        packets[i][0] = 0;
        packets[i][1] = 3;
        packets[i][2] = (uint8_t)(i >> 8);
        packets[i][3] = (uint8_t)i;
        lens[i] = stftp_seal(&tx, packets[i], sizeof packets[i],
                             wires[i], sizeof wires[i]);
    }
    check("receive window: 65 records sealed",
          lens[0] == 28 && lens[64] == 28);
    check("receive window: first and newest open",
          stftp_open(&rx, wires[0], lens[0], out, sizeof out) == 12 &&
          stftp_open(&rx, wires[64], lens[64], out, sizeof out) == 12);
    check("receive window: oldest is outside recovery window",
          stftp_open(&rx, wires[0], lens[0], out, sizeof out) == -1 &&
          !rx.rx_replay);
    check("receive window: missing record inside window opens",
          stftp_open(&rx, wires[1], lens[1], out, sizeof out) == 12);
    check("receive window: identical record inside window is replay",
          stftp_open(&rx, wires[1], lens[1], out, sizeof out) == -1 &&
          rx.rx_replay);
    memcpy(damaged, wires[1], sizeof damaged);
    damaged[sizeof damaged - 1] ^= 1;
    check("receive window: damaged replay is not authenticated",
          stftp_open(&rx, damaged, lens[1], out, sizeof out) == -1 &&
          !rx.rx_replay);
    stftp_end(&tx);
    stftp_end(&rx);
}

static void opcode_nonce_spaces(void)
{
    static struct stftp_session tx, rx;
    uint8_t data[12] = { 0, 3, 0, 1, 'd', 'a', 't', 'a', '1', '2', '3', '4' };
    uint8_t ack[4] = { 0, 4, 0, 1 };
    uint8_t wd[64], wa[64], out[64];
    int nd, na;

    stftp_end(&tx);
    stftp_end(&rx);
    tx.active = rx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    nd = stftp_seal(&tx, data, sizeof data, wd, sizeof wd);
    na = stftp_seal(&tx, ack, sizeof ack, wa, sizeof wa);
    check("opcode nonces: DATA and ACK with one block both seal",
          nd == 28 && na == 20);
    check("opcode nonces: DATA opens", stftp_open(&rx, wd, nd, out, sizeof out) == 12);
    check("opcode nonces: ACK with same block opens",
          stftp_open(&rx, wa, na, out, sizeof out) == 4 &&
          rx.rx_windows[STFTP_WINDOW_DATA].used == 1 && rx.rx_windows[STFTP_WINDOW_ACK].used == 1);
    check("opcode nonces: DATA duplicate is recognized",
          stftp_open(&rx, wd, nd, out, sizeof out) == -1 && rx.rx_replay);
    check("opcode nonces: ACK duplicate is recognized",
          stftp_open(&rx, wa, na, out, sizeof out) == -1 && rx.rx_replay);
    stftp_end(&tx);
    stftp_end(&rx);
}

static void opcode_window_independence(void)
{
    static struct stftp_session tx, rx;
    uint8_t data1[12] = { 0, 3, 0, 1, 'd', 'a', 't', 'a', '1', '2', '3', '4' };
    uint8_t data2[12] = { 0, 3, 0, 2, 'd', 'a', 't', 'a', '5', '6', '7', '8' };
    uint8_t data100[12] = { 0, 3, 0, 100, 'd', 'a', 't', 'a', '1', '0', '0', '0' };
    uint8_t ack1[4] = { 0, 4, 0, 1 };
    uint8_t ack2[4] = { 0, 4, 0, 2 };
    uint8_t ack100[4] = { 0, 4, 0, 100 };
    uint8_t w1[64], w2[64], w3[64], out[64];
    int phase;

    for (phase = 0; phase < 2; phase++) {
        const uint8_t *first, *second, *third;
        int first_len, second_len, third_len, n1, n2, n3;
        int send_ok, receive_ok;

        stftp_end(&tx);
        stftp_end(&rx);
        tx.active = rx.active = true;
        memset(tx.ktx, 0x42, sizeof tx.ktx);
        memcpy(rx.krx, tx.ktx, sizeof rx.krx);
        if (!phase) {
            first = data1; first_len = sizeof data1;
            second = ack100; second_len = sizeof ack100;
            third = data2; third_len = sizeof data2;
        } else {
            first = ack1; first_len = sizeof ack1;
            second = data100; second_len = sizeof data100;
            third = ack2; third_len = sizeof ack2;
        }
        n1 = stftp_seal(&tx, first, first_len, w1, sizeof w1);
        n2 = stftp_seal(&tx, second, second_len, w2, sizeof w2);
        n3 = stftp_seal(&tx, third, third_len, w3, sizeof w3);
        send_ok = n1 == first_len + STFTP_TAG &&
                  n2 == second_len + STFTP_TAG &&
                  n3 == third_len + STFTP_TAG;
        check(phase ? "opcode windows: ACK advances independently of DATA" :
                      "opcode windows: DATA advances independently of ACK",
              send_ok && tx.tx_windows[STFTP_WINDOW_DATA].hi ==
                  (phase ? 100 : 2) &&
                  tx.tx_windows[STFTP_WINDOW_ACK].hi == (phase ? 2 : 100));
        receive_ok = send_ok &&
            stftp_open(&rx, w1, n1, out, sizeof out) == first_len &&
            stftp_open(&rx, w2, n2, out, sizeof out) == second_len &&
            stftp_open(&rx, w3, n3, out, sizeof out) == third_len &&
            rx.rx_windows[STFTP_WINDOW_DATA].hi == (phase ? 100 : 2) &&
            rx.rx_windows[STFTP_WINDOW_ACK].hi == (phase ? 2 : 100);
        check(phase ? "opcode windows: ACK receive window is independent" :
                      "opcode windows: DATA receive window is independent",
              receive_ok);
    }
    stftp_end(&tx);
    stftp_end(&rx);
}

static void ack_shape(void)
{
    static struct stftp_session tx, rx;
    uint8_t extended[5] = { 0, 4, 0, 1, 'x' };
    uint8_t valid[4] = { 0, 4, 0, 1 };
    uint8_t wire[64], out[64], nonce[12] = { 0 };
    uint64_t n = ((uint64_t)4 << 56) | 1;
    crypto_aead_ctx ctx;
    int i, w;

    stftp_end(&tx);
    stftp_end(&rx);
    tx.active = rx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    check("ACK with a payload is not sealed",
          stftp_seal(&tx, extended, sizeof extended, wire, sizeof wire) == -1 &&
          !tx.tx_windows[STFTP_WINDOW_ACK].used);

    /* Construct an authenticated extended ACK directly: the open path must
     * reject its shape even when its AEAD tag is valid. */
    for (i = 0; i < 8; i++)
        nonce[4 + i] = n >> (8 * i);
    crypto_aead_init_ietf(&ctx, tx.ktx, nonce);
    memcpy(wire, extended, 4);
    crypto_aead_write(&ctx, wire + 4, wire + 5, wire, 4,
                      extended + 4, 1);
    crypto_wipe(&ctx, sizeof ctx);
    check("authenticated extended ACK is refused without consuming nonce",
          stftp_open(&rx, wire, 21, out, sizeof out) == -1 &&
          !rx.rx_windows[STFTP_WINDOW_DATA].hi && !rx.rx_windows[STFTP_WINDOW_ACK].used);

    w = stftp_seal(&tx, valid, sizeof valid, wire, sizeof wire);
    check("valid ACK still opens after malformed shape",
          w == 20 && stftp_open(&rx, wire, w, out, sizeof out) == 4 &&
          rx.rx_windows[STFTP_WINDOW_ACK].used == 1);
    stftp_end(&tx);
    stftp_end(&rx);
}

static void overlap_bounds(void)
{
    static struct stftp_session tx, rx;
    uint8_t pkt[64] = { 0, 3, 0, 1, 'd', 'a', 't', 'a' };
    uint8_t wire[64], storage[128], out[64];
    int n;

    stftp_end(&tx);
    stftp_end(&rx);
    tx.active = rx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    n = stftp_seal(&tx, pkt, 12, wire, sizeof wire);
    check("overlap: initial record seals", n == 28);
    memcpy(storage, wire, (size_t)n);
    check("overlap: partial open overlap is inert",
          stftp_open(&rx, storage, n, storage + 1, sizeof storage - 1) == -1 &&
          !rx.rx_windows[STFTP_WINDOW_DATA].hi && !rx.rx_windows[STFTP_WINDOW_DATA].used && !rx.rx_replay);
    check("overlap: disjoint open still works",
          stftp_open(&rx, wire, n, out, sizeof out) == 12 &&
          !memcmp(out, pkt, 12));

    stftp_end(&tx);
    tx.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memset(pkt, 0, sizeof pkt);
    pkt[1] = 3; pkt[3] = 1;
    check("overlap: partial seal overlap is inert",
          stftp_seal(&tx, pkt, 12, pkt + 1, sizeof pkt - 1) == -1 &&
          !tx.tx_windows[STFTP_WINDOW_DATA].hi && !tx.tx_windows[STFTP_WINDOW_DATA].used);
    stftp_end(&tx);
    stftp_end(&rx);
}

static void deliver_replay(void)
{
    static struct stftp_session tx, rx, fresh;
    uint8_t p1[12] = { 0, 3, 0, 1, '1', '2', '3', '4', '5', '6', '7', '8' };
    uint8_t p2[12] = { 0, 3, 0, 2, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };
    uint8_t changed[12], w1[64], w2[64], wc[64], out[64];
    int n1, n2, nc;

    stftp_end(&tx);
    stftp_end(&rx);
    stftp_end(&fresh);
    tx.active = rx.active = fresh.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    memcpy(fresh.ktx, tx.ktx, sizeof fresh.ktx);
    rx.window = 1;
    check("deliver replay: receive buffer reserved", !stftp_reserve(&rx, 0));

    n1 = stftp_seal(&tx, p1, sizeof p1, w1, sizeof w1);
    n2 = stftp_seal(&tx, p2, sizeof p2, w2, sizeof w2);
    memcpy(rx.rx, w2, n2);
    check("deliver replay: out-of-order record delivered",
          stftp_deliver(&rx, n2, out, sizeof out) == 12);
    memcpy(rx.rx, w1, n1);
    check("deliver replay: earlier record delivered",
          stftp_deliver(&rx, n1, out, sizeof out) == 12);
    memcpy(rx.rx, w2, n2);
    check("deliver replay: identical retransmission remains available",
          stftp_deliver(&rx, n2, out, sizeof out) == 12);

    memcpy(changed, p1, sizeof changed);
    changed[4] ^= 1;
    nc = stftp_seal(&fresh, changed, sizeof changed, wc, sizeof wc);
    memcpy(rx.rx, wc, nc);
    check("deliver replay: different record with a used nonce is refused",
          stftp_deliver(&rx, nc, out, sizeof out) == -1);
    stftp_end(&tx);
    stftp_end(&rx);
    stftp_end(&fresh);
}

static void deliver_bounds(void)
{
    static struct stftp_session tx, rx, fresh;
    uint8_t p1[12] = { 0, 3, 0, 1, '1', '2', '3', '4', '5', '6', '7', '8' };
    uint8_t p2[12] = { 0, 3, 0, 2, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };
    uint8_t w1[64], w2[64], bad[64], out[64];
    int n1, n2, i;

    stftp_end(&tx);
    stftp_end(&rx);
    stftp_end(&fresh);
    tx.active = rx.active = fresh.active = true;
    memset(tx.ktx, 0x42, sizeof tx.ktx);
    memcpy(rx.krx, tx.ktx, sizeof rx.krx);
    memcpy(fresh.krx, tx.ktx, sizeof fresh.krx);
    rx.window = 1;
    check("deliver bounds: receive buffer reserved", !stftp_reserve(&rx, 0));
    n1 = stftp_seal(&tx, p1, sizeof p1, w1, sizeof w1);
    n2 = stftp_seal(&tx, p2, sizeof p2, w2, sizeof w2);

    /* A destination too small for even the TFTP header is not an
     * authenticated delivery and must not consume the record nonce. */
    for (i = 0; i < 3; i++) {
        int capacity = i == 0 ? 0 : i == 1 ? 1 : 3;

        memcpy(rx.rx, w1, n1);
        memset(out, 0xa5, sizeof out);
        check("deliver bounds: short destination is inert",
              stftp_deliver(&rx, n1, out, capacity) == -1 &&
              rx.rx_windows[STFTP_WINDOW_DATA].hi == 0 && rx.rx_windows[STFTP_WINDOW_DATA].used == 0 && !rx.rx_replay &&
              out[0] == 0xa5);
    }
    check("open bounds: zero destination is inert",
          stftp_open(&fresh, w1, n1, out, 0) == -1 &&
          fresh.rx_windows[STFTP_WINDOW_DATA].hi == 0 && fresh.rx_windows[STFTP_WINDOW_DATA].used == 0 && !fresh.rx_replay);
    check("open bounds: short destination is inert",
          stftp_open(&fresh, w1, n1, out, 4) == -1 &&
          fresh.rx_windows[STFTP_WINDOW_DATA].hi == 0 && fresh.rx_windows[STFTP_WINDOW_DATA].used == 0 && !fresh.rx_replay);
    check("open bounds: full destination still opens",
          stftp_open(&fresh, w1, n1, out, sizeof out) == 12 &&
          !memcmp(out, p1, sizeof p1));

    /* With a complete header, an oversized DATA record is authenticated and
     * reported at its original length.  Its identical retransmission remains
     * available, while a damaged copy does not change the replay state. */
    memcpy(rx.rx, w1, n1);
    memset(out, 0xa5, sizeof out);
    check("deliver bounds: header-only DATA reports original length",
          stftp_deliver(&rx, n1, out, 4) == 12 &&
          !memcmp(out, p1, 4) && out[4] == 0xa5 &&
          rx.rx_windows[STFTP_WINDOW_DATA].hi == 1 && rx.rx_windows[STFTP_WINDOW_DATA].used == 1);
    memcpy(rx.rx, w1, n1);
    check("deliver bounds: truncated retransmission remains available",
          stftp_deliver(&rx, n1, out, 4) == 12 && rx.rx_replay &&
          rx.rx_windows[STFTP_WINDOW_DATA].hi == 1 && rx.rx_windows[STFTP_WINDOW_DATA].used == 1);
    memcpy(bad, w1, n1);
    bad[n1 - 1] ^= 1;
    memcpy(rx.rx, bad, n1);
    check("deliver bounds: damaged duplicate is inert",
          stftp_deliver(&rx, n1, out, sizeof out) == -1 &&
          !rx.rx_replay && rx.rx_windows[STFTP_WINDOW_DATA].hi == 1 && rx.rx_windows[STFTP_WINDOW_DATA].used == 1);
    memcpy(rx.rx, w1, n1);
    memset(out, 0, sizeof out);
    check("deliver bounds: exact destination still opens replay",
          stftp_deliver(&rx, n1, out, sizeof p1) == 12 &&
          !memcmp(out, p1, sizeof p1) && rx.rx_replay);

    memcpy(rx.rx, w2, n2);
    check("deliver bounds: new DATA with short destination is reported",
          stftp_deliver(&rx, n2, out, 4) == 12 &&
          rx.rx_windows[STFTP_WINDOW_DATA].hi == 2 && rx.rx_windows[STFTP_WINDOW_DATA].used == 3);
    memcpy(rx.rx, w2, n2);
    check("deliver bounds: new DATA retransmission remains available",
          stftp_deliver(&rx, n2, out, sizeof out) == 12 && rx.rx_replay);
    stftp_end(&tx);
    stftp_end(&rx);
    stftp_end(&fresh);
}

static void invalid_arguments(void)
{
    uint8_t out[64], msg[48] = { 0 };
    size_t len = 123, plen = 123;
    struct stftp_session s = { 0 }, huge = { 0 };

    huge.window = 1;
    check("reserve rejects a capacity beyond int interfaces",
          stftp_reserve(&huge, (size_t)INT_MAX) == -1);
    out[0] = 0xa5;
    check("b64 encode rejects a missing input without stale output",
          stftp_b64_encode(NULL, 1, (char *)out) == 0 && out[0] == 0);
    check("b64 decode rejects a NULL input and clears the length",
          stftp_b64_decode(NULL, out, sizeof out, &len) == -1 && len == 0);
    len = 123;
    check("b64 decode rejects a NULL output with capacity",
          stftp_b64_decode("", NULL, 1, &len) == -1 && len == 0);
    len = 123;
    check("b64 decode accepts empty input with a NULL output",
          stftp_b64_decode("", NULL, 0, &len) == 0 && len == 0);
    check("b64 decode rejects a NULL length",
          stftp_b64_decode("", out, sizeof out, NULL) == -1);
    len = 123;
    check("client finish invalid arguments clear the length",
          stftp_client_finish(NULL, "", out, &len, &s) == -1 && len == 0);
    len = 123;
    check("server request invalid arguments clear the length",
          stftp_server_request(NULL, NULL, 0, NULL, out, &len) == NULL &&
          len == 0);
    plen = 123;
    check("Noise read invalid arguments clear the length",
          stftp_hs_read(NULL, msg, sizeof msg, out, &plen) == -1 && plen == 0);
    stftp_end(NULL);                 /* NULL cleanup is explicitly safe */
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
    receive_window_boundary();
    opcode_nonce_spaces();
    opcode_window_independence();
    ack_shape();
    overlap_bounds();
    deliver_replay();
    deliver_bounds();
    cache_bounds();
    cache_api_bounds();
    cache_opcode_independence();
    error_nonce();
    invalid_arguments();
    check("max_size 100 accepted", !load("100"));
    check("max_size -1 rejected", load("-1") == -1);
    check("max_size +1 rejected", load("+1") == -1);
    check("max_size overflow rejected", load("99999999999999999999") == -1);
    check("max_size trailing junk rejected", load("10k") == -1);
    puts(failed ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failed;
}
