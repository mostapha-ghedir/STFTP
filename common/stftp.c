#include "config.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#ifdef __linux__
# include <sys/random.h>
#endif
#include <arpa/inet.h>
#include "stftp.h"
#include "crypto/monocypher.h"

#define OP_DATA  3
#define OP_ACK   4
#define OP_ERROR 5

void stftp_wipe(void *p, size_t n)
{
    crypto_wipe(p, n);
}

int stftp_random(void *buf, size_t len)
{
    uint8_t *p = buf;

    while (len) {
#ifdef __linux__
        ssize_t n = getrandom(p, len, 0);
#else
        int fd = open("/dev/urandom", O_RDONLY);
        ssize_t n = fd < 0 ? -1 : read(fd, p, len);
        if (fd >= 0)
            close(fd);
#endif
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= n;
    }
    return 0;
}

/* --- key files --- */

static int unhex(const char *s, uint8_t *out, size_t len)
{
    size_t i;

    if (strlen(s) != 2 * len)
        return -1;
    for (i = 0; i < 2 * len; i++) {
        int c = tolower((unsigned char)s[i]), v;

        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        else
            return -1;
        out[i / 2] = (i & 1) ? (out[i / 2] | v) : (v << 4);
    }
    return 0;
}

static FILE *open_keyfile(const char *path)
{
    struct stat st;
    FILE *f = fopen(path, "r");

    if (!f)
        return NULL;
    if (fstat(fileno(f), &st) || !S_ISREG(st.st_mode) || (st.st_mode & 077)) {
        fclose(f);
        errno = EPERM;          /* must not be group/world accessible */
        return NULL;
    }
    return f;
}

/* Split a line into at most max fields; '#' starts a comment */
static int fields(char *line, char **f, int max)
{
    int n = 0;
    char *tok;

    line[strcspn(line, "#")] = '\0';
    for (tok = strtok(line, " \t\r\n"); tok; tok = strtok(NULL, " \t\r\n")) {
        if (n == max)
            return max + 1;
        f[n++] = tok;
    }
    return n;
}

static int cmp_key(const void *a, const void *b)
{
    return memcmp(((const struct stftp_key *)a)->kid,
                  ((const struct stftp_key *)b)->kid, 8);
}

int stftp_load_keys(const char *path, struct stftp_keytab *t)
{
    char line[4096], *fl[5], *end;
    size_t cap = 0, i;
    FILE *f = open_keyfile(path);
    int rv = -1;

    memset(t, 0, sizeof *t);
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        struct stftp_key k;
        int n;

        if (!strchr(line, '\n') && !feof(f))
            goto bad;
        n = fields(line, fl, 5);
        if (!n)
            continue;
        memset(&k, 0, sizeof k);
        if (n != 5 || unhex(fl[0], k.kid, 8) || unhex(fl[1], k.psk, 32))
            goto bad;
        k.rd = !strcmp(fl[2], "r") || !strcmp(fl[2], "rw");
        k.wr = !strcmp(fl[2], "w") || !strcmp(fl[2], "rw");
        if ((!k.rd && !k.wr) || fl[3][0] != '/' || !isdigit((unsigned char)fl[4][0]))
            goto bad;
        errno = 0;
        k.max_size = strtoull(fl[4], &end, 10);
        if (errno || *end)
            goto bad;
        if (t->count == cap) {
            /* Do not use realloc: it would leave key copies behind */
            size_t ncap = cap ? cap * 2 : 16;
            struct stftp_key *nk = calloc(ncap, sizeof *nk);

            if (!nk)
                goto bad;
            if (cap) {
                memcpy(nk, t->keys, cap * sizeof *nk);
                crypto_wipe(t->keys, cap * sizeof *nk);
                free(t->keys);
            }
            t->keys = nk;
            cap = ncap;
        }
        k.dir = strdup(fl[3]);
        if (!k.dir)
            goto bad;
        t->keys[t->count++] = k;
        crypto_wipe(&k, sizeof k);
    }
    if (!t->count || ferror(f))
        goto bad;
    qsort(t->keys, t->count, sizeof *t->keys, cmp_key);
    for (i = 1; i < t->count; i++)
        if (!cmp_key(&t->keys[i - 1], &t->keys[i]))
            goto bad;           /* duplicate kid */
    rv = 0;
bad:
    crypto_wipe(line, sizeof line);
    fclose(f);
    if (rv) {
        stftp_free_keys(t);
        errno = EINVAL;
    }
    return rv;
}

void stftp_free_keys(struct stftp_keytab *t)
{
    size_t i;

    for (i = 0; i < t->count; i++)
        free(t->keys[i].dir);
    if (t->keys)
        crypto_wipe(t->keys, t->count * sizeof *t->keys);
    free(t->keys);
    memset(t, 0, sizeof *t);
}

int stftp_load_client_key(const char *path, uint8_t kid[8], uint8_t psk[32])
{
    char line[512], *fl[2];
    FILE *f = open_keyfile(path);
    int found = 0;

    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        int n = fields(line, fl, 2);

        if (!n)
            continue;
        if (found++ || n != 2 || unhex(fl[0], kid, 8) || unhex(fl[1], psk, 32)) {
            found = 0;
            break;
        }
    }
    crypto_wipe(line, sizeof line);
    fclose(f);
    if (found != 1) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

const struct stftp_key *stftp_find_key(const struct stftp_keytab *t,
                                       const uint8_t kid[8])
{
    size_t lo = 0, hi = t->count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = memcmp(t->keys[mid].kid, kid, 8);

        if (!c)
            return &t->keys[mid];
        if (c < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return NULL;
}

/* --- unpadded base64url --- */

static const char b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* out needs (len * 4 + 2) / 3 + 1 bytes */
size_t stftp_b64_encode(const uint8_t *in, size_t len, char *out)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t i, o = 0;

    for (i = 0; i < len; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out[o++] = b64[(acc >> bits) & 63];
        }
    }
    if (bits)
        out[o++] = b64[(acc << (6 - bits)) & 63];
    out[o] = '\0';
    return o;
}

int stftp_b64_decode(const char *in, uint8_t *out, size_t max, size_t *len)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;

    for (; *in; in++) {
        const char *p = strchr(b64, *in);

        if (!p)
            return -1;
        acc = (acc << 6) | (p - b64);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= max)
                return -1;
            out[o++] = acc >> bits;
        }
    }
    if (bits >= 6 || (acc & ((1u << bits) - 1)))
        return -1;              /* non-canonical */
    *len = o;
    return 0;
}

/* --- handshake --- */

#define PROLOGUE_LEN 19

static void prologue(uint8_t p[PROLOGUE_LEN], uint16_t opcode,
                     const uint8_t kid[8])
{
    memcpy(p, "S-TFTP/1", 8);
    p[8] = opcode >> 8;
    p[9] = opcode;
    p[10] = 1;                  /* version */
    memcpy(p + 11, kid, 8);
}

int stftp_client_request(struct stftp_hs *hs, const uint8_t kid[8],
                         const uint8_t psk[32], uint16_t opcode,
                         const uint8_t *p1, size_t p1len, char *value)
{
    uint8_t p[PROLOGUE_LEN], msg[9 + STFTP_MAX_P1 + 48], e[32];

    if (p1len > STFTP_MAX_P1 || stftp_random(e, 32))
        return -1;
    prologue(p, opcode, kid);
    stftp_hs_init(hs, 1, psk, p, sizeof p);
    msg[0] = 1;
    memcpy(msg + 1, kid, 8);
    stftp_hs_write(hs, e, p1, p1len, msg + 9);
    crypto_wipe(e, 32);
    stftp_b64_encode(msg, 9 + p1len + 48, value);
    return 0;
}

static void start_session(struct stftp_session *s, const uint8_t tx[32],
                          const uint8_t rx[32])
{
    /* Buffers may already be reserved: leave them in place */
    s->tx_hi = s->rx_hi = 0;
    s->err_len = 0;
    memset(s->sent_tag, 0, sizeof s->sent_tag);
    memcpy(s->ktx, tx, 32);
    memcpy(s->krx, rx, 32);
    s->active = true;
}

/* Works on a copy: an invalid OACK must not disturb the handshake */
int stftp_client_finish(const struct stftp_hs *hs0, const char *value,
                        uint8_t *p2, size_t *p2len, struct stftp_session *s)
{
    uint8_t msg[STFTP_MAX_P2 + 48], i2r[32], r2i[32];
    struct stftp_hs hs = *hs0;
    size_t len;
    int rv = -1;

    if (!stftp_b64_decode(value, msg, sizeof msg, &len) &&
        !stftp_hs_read(&hs, msg, len, p2, p2len)) {
        stftp_hs_split(&hs, i2r, r2i);
        start_session(s, i2r, r2i);
        crypto_wipe(i2r, 32);
        crypto_wipe(r2i, 32);
        rv = 0;
    }
    crypto_wipe(&hs, sizeof hs);
    return rv;
}

const struct stftp_key *
stftp_server_request(struct stftp_hs *hs, const struct stftp_keytab *t,
                     uint16_t opcode, const char *value,
                     uint8_t *p1, size_t *p1len)
{
    uint8_t p[PROLOGUE_LEN], msg[9 + STFTP_MAX_P1 + 48];
    const struct stftp_key *k;
    size_t len;

    if (stftp_b64_decode(value, msg, sizeof msg, &len) ||
        len < 9 + 48 || msg[0] != 1)
        return NULL;
    k = stftp_find_key(t, msg + 1);
    if (!k)
        return NULL;
    prologue(p, opcode, k->kid);
    stftp_hs_init(hs, 0, k->psk, p, sizeof p);
    if (stftp_hs_read(hs, msg + 9, len - 9, p1, p1len))
        return NULL;
    return k;
}

int stftp_server_reply(struct stftp_hs *hs, const uint8_t *p2, size_t p2len,
                       char *value, struct stftp_session *s)
{
    uint8_t msg[STFTP_MAX_P2 + 48], e[32], i2r[32], r2i[32], zero[32] = { 0 };
    uint8_t dh[32];

    if (p2len > STFTP_MAX_P2 || stftp_random(e, 32))
        return -1;
    crypto_x25519(dh, e, hs->re);
    if (!crypto_verify32(dh, zero))
        return -1;              /* low-order client key */
    crypto_wipe(dh, 32);
    stftp_hs_write(hs, e, p2, p2len, msg);
    stftp_b64_encode(msg, p2len + 48, value);
    stftp_hs_split(hs, i2r, r2i);
    start_session(s, r2i, i2r);
    crypto_wipe(e, 32);
    crypto_wipe(i2r, 32);
    crypto_wipe(r2i, 32);
    crypto_wipe(hs, sizeof *hs);
    return 0;
}

/* --- record layer --- */

/* The only value in [expected-32768, expected+32767] with these low bits */
static int seq_recover(uint64_t expected, uint16_t low, uint64_t *seq)
{
    int64_t v = (int64_t)(expected & ~(uint64_t)0xffff) + low;

    if (v - (int64_t)expected > 32767)
        v -= 65536;
    else if ((int64_t)expected - v > 32768)
        v += 65536;
    if (v < 0 || v >= (int64_t)1 << 56)
        return -1;
    *seq = v;
    return 0;
}

static void record_nonce(uint8_t nonce[12], uint16_t op, uint64_t seq)
{
    uint64_t n = ((uint64_t)op << 56) | seq;
    int i;

    memset(nonce, 0, 4);
    for (i = 0; i < 8; i++)
        nonce[4 + i] = n >> (8 * i);
}

/*
 * A nonce may be used again only to rebuild the identical DATA record.  A
 * different plaintext gives a different tag: such a record must not be sent,
 * nor may a block that is too old to be checked.
 */
static int record_data_tag(struct stftp_session *s, uint64_t seq,
                           const uint8_t tag[STFTP_TAG])
{
    uint8_t *slot = s->sent_tag[seq % STFTP_MAX_WINDOW];
    uint64_t i;

    if (seq > s->tx_hi) {
        /* Forget the slots of any skipped blocks */
        for (i = seq - 1; i > s->tx_hi && seq - i < STFTP_MAX_WINDOW; i--)
            memset(s->sent_tag[i % STFTP_MAX_WINDOW], 0, STFTP_TAG);
        memcpy(slot, tag, STFTP_TAG);
        s->tx_hi = seq;
        return 0;
    }
    if (s->tx_hi - seq >= STFTP_MAX_WINDOW)
        return -1;
    return crypto_verify16(slot, tag);
}

/*
 * The nonce derives from the block number on the wire, so a retransmission
 * of the same packet produces identical bytes.  ACK records have an empty
 * plaintext and are identical by construction.
 */
int stftp_seal(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12];
    crypto_aead_ctx ctx;
    uint64_t seq = 0;
    uint16_t op;

    if (!s->active || len < 4 || len + STFTP_TAG > outsize)
        return -1;
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        if (seq_recover(s->tx_hi, (in[2] << 8) | in[3], &seq))
            return -1;
        if (op == OP_ACK && seq > s->tx_hi)
            s->tx_hi = seq;
    } else if (op != OP_ERROR) {
        return -1;
    }
    record_nonce(nonce, op, seq);
    memcpy(o, in, 4);
    crypto_aead_init_ietf(&ctx, s->ktx, nonce);
    crypto_aead_write(&ctx, o + 4, o + len, o, 4, in + 4, len - 4);
    crypto_wipe(&ctx, sizeof ctx);
    if (op == OP_DATA && record_data_tag(s, seq, o + len)) {
        crypto_wipe(o, len + STFTP_TAG);
        return -1;
    }
    return len + STFTP_TAG;
}

int stftp_open(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12];
    crypto_aead_ctx ctx;
    uint64_t seq = 0;
    uint16_t op;
    int plen = len - STFTP_TAG, rv;

    if (!s->active || plen < 4 || plen > outsize)
        return -1;
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        if (seq_recover(s->rx_hi, (in[2] << 8) | in[3], &seq))
            return -1;
    } else if (op != OP_ERROR) {
        return -1;
    }
    record_nonce(nonce, op, seq);
    crypto_aead_init_ietf(&ctx, s->krx, nonce);
    rv = crypto_aead_read(&ctx, o + 4, in + plen, in, 4, in + 4, plen - 4);
    crypto_wipe(&ctx, sizeof ctx);
    if (rv)
        return -1;
    if (o != in)
        memcpy(o, in, 4);
    if (seq > s->rx_hi)
        s->rx_hi = seq;
    return plen;
}

int stftp_send(struct stftp_session *s, int fd, const void *pkt, int len,
               const struct sockaddr *sa, socklen_t salen)
{
    const void *p = pkt;
    int n = len;

    if (s->active) {
        const uint8_t *in = pkt;
        bool is_error = len >= 4 && !in[0] && in[1] == OP_ERROR;

        if (is_error && s->err_len) {
            p = s->err;         /* never a second distinct ERROR */
            n = s->err_len;
        } else {
            int plen = len;

            if (is_error && plen > (int)sizeof s->err - STFTP_TAG)
                plen = sizeof s->err - STFTP_TAG;
            if (!s->tx && stftp_reserve(s, 0))
                return -1;
            n = stftp_seal(s, pkt, plen, s->tx, s->cap);
            if (n < 0) {
                errno = EINVAL;
                return -1;
            }
            p = s->tx;
            if (is_error)
                memcpy(s->err, s->tx, s->err_len = n);
        }
    }
    return sendto(fd, p, n, 0, sa, salen) == n ? len : -1;
}

/* Large enough for any ERROR, and for control packets with a tiny blksize */
#define MIN_BLOCK 600

int stftp_reserve(struct stftp_session *s, size_t blksize)
{
    size_t cap = (blksize > MIN_BLOCK ? blksize : MIN_BLOCK) + 4 + STFTP_TAG;
    uint8_t *tx, *rx;

    if (cap <= s->cap)
        return 0;
    tx = malloc(cap);
    rx = malloc(cap);
    if (!tx || !rx) {
        free(tx);
        free(rx);
        return -1;
    }
    if (s->cap) {
        crypto_wipe(s->tx, s->cap);
        crypto_wipe(s->rx, s->cap);
        free(s->tx);
        free(s->rx);
    }
    s->tx = tx;
    s->rx = rx;
    s->cap = cap;
    return 0;
}

void stftp_end(struct stftp_session *s)
{
    if (s->cap) {
        crypto_wipe(s->tx, s->cap);
        crypto_wipe(s->rx, s->cap);
        free(s->tx);
        free(s->rx);
    }
    crypto_wipe(s, sizeof *s);
}

/* A truncated datagram cannot be authenticated, so it is dropped */
int stftp_deliver(struct stftp_session *s, int len, void *out, int outsize)
{
    int n;

    if (len < 0 || (size_t)len > s->cap)
        return -1;
    n = stftp_open(s, s->rx, len, s->rx, s->cap);
    if (n < 0)
        return -1;
    if (n < outsize)
        outsize = n;
    memcpy(out, s->rx, outsize);
    /* Report oversized DATA as such; never overstate control packets */
    return (s->rx[1] == OP_DATA && !s->rx[0]) ? n : outsize;
}
