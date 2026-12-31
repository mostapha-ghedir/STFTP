#include "config.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifndef STFTP_EMBEDDED
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#ifdef __linux__
# include <sys/random.h>
#endif
#include <arpa/inet.h>
#endif
#include "stftp.h"
#include "crypto/monocypher.h"
#ifdef STFTP_OPENSSL
#include <openssl/evp.h>
#endif

#define OP_DATA  3
#define OP_ACK   4
#define OP_ERROR 5

void stftp_wipe(void *p, size_t n)
{
    crypto_wipe(p, n);
}

#ifdef STFTP_TEST
void (*stftp_test_rng)(void *, size_t);
#endif

#ifndef STFTP_EMBEDDED          /* firmware supplies stftp_random() and has no key files */
int stftp_random(void *buf, size_t len)
{
    uint8_t *p = buf;

#ifdef STFTP_TEST
    if (stftp_test_rng) {
        stftp_test_rng(buf, len);
        return 0;
    }
#endif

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

#endif /* !STFTP_EMBEDDED */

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

    if (!out)
        return 0;
    if (!in && len) {
        out[0] = '\0';
        return 0;
    }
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

    if (!len)
        return -1;
    *len = 0;
    if (!in || (!out && max))
        return -1;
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

#define PROLOGUE_LEN 22

static void prologue(uint8_t p[PROLOGUE_LEN], uint16_t opcode,
                     const uint8_t kid[8])
{
    memcpy(p, "NoiseTFTP/1", 11);
    p[11] = opcode >> 8;
    p[12] = opcode;
    p[13] = 1;                  /* version */
    memcpy(p + 14, kid, 8);
}

int stftp_client_request(struct stftp_hs *hs, const uint8_t kid[8],
                         const uint8_t psk[32], uint16_t opcode,
                         const uint8_t *p1, size_t p1len, char *value)
{
    uint8_t p[PROLOGUE_LEN], msg[9 + STFTP_MAX_P1 + 48], e[32] = { 0 };
    int rv = -1;

    if (!hs || !kid || !psk || !value || (p1len && !p1) ||
        p1len > STFTP_MAX_P1)
        return -1;
    if (stftp_random(e, sizeof e))
        goto out;
    prologue(p, opcode, kid);
    stftp_hs_init(hs, 1, psk, p, sizeof p);
    msg[0] = 1;
    memcpy(msg + 1, kid, 8);
    if (stftp_hs_write(hs, e, p1, p1len, msg + 9) != p1len + 48)
        goto out;
    stftp_b64_encode(msg, 9 + p1len + 48, value);
    rv = 0;
out:
    crypto_wipe(e, sizeof e);
    return rv;
}

static void drop_cache(struct stftp_session *s)
{
    unsigned int i;

    for (i = 0; i < 2; i++) {
        struct stftp_record_cache *c = &s->caches[i];

        if (c->records) {
            /* The window is negotiated state, not the allocation size.  Use
             * the size recorded when this opcode's cache was allocated. */
            crypto_wipe(c->records, c->bytes);
            free(c->records);
        }
        memset(c, 0, sizeof *c);
    }
}

static void drop_replay(struct stftp_session *s)
{
    size_t entries = 2 * STFTP_MAX_WINDOW;

    if (s->rx_tags) {
        crypto_wipe(s->rx_tags, entries * sizeof *s->rx_tags);
        free(s->rx_tags);
    }
    if (s->rx_lens) {
        crypto_wipe(s->rx_lens, entries * sizeof *s->rx_lens);
        free(s->rx_lens);
    }
    s->rx_tags = NULL;
    s->rx_lens = NULL;
}

static int ensure_replay(struct stftp_session *s)
{
    size_t entries = 2 * STFTP_MAX_WINDOW;

    if (s->rx_tags && s->rx_lens)
        return 0;
    if (s->rx_tags || s->rx_lens)
        return -1;              /* inconsistent partially initialized state */
    s->rx_tags = calloc(entries, sizeof *s->rx_tags);
    s->rx_lens = calloc(entries, sizeof *s->rx_lens);
    if (!s->rx_tags || !s->rx_lens) {
        drop_replay(s);
        return -1;
    }
    return 0;
}

static void start_session(struct stftp_session *s, const uint8_t tx[32],
                          const uint8_t rx[32])
{
    /* The receive buffer may already be reserved: leave it in place. */
    drop_cache(s);
    drop_replay(s);
    memset(s->tx_windows, 0, sizeof s->tx_windows);
    memset(s->rx_windows, 0, sizeof s->rx_windows);
    s->rx_err = false;
    s->rx_replay = false;
    s->err_len = 0;
    s->err_sealed = false;
    memcpy(s->ktx, tx, 32);
    memcpy(s->krx, rx, 32);
    s->active = true;
}

/* A logical P2 is a sequence of non-empty name/value pairs.  Padding has
 * already been removed by the caller; in particular, a dangling name or an
 * empty value must not be mistaken for a valid terminator. */
static bool p2_valid(const uint8_t *p2, size_t len)
{
    size_t pos = 0;

    if (!len)
        return true;
    while (pos < len) {
        const uint8_t *nul = memchr(p2 + pos, 0, len - pos);

        if (!nul || nul == p2 + pos)
            return false;
        pos = (size_t)(nul - p2) + 1;
        if (pos == len)
            return false;       /* option name without a value */
        nul = memchr(p2 + pos, 0, len - pos);
        if (!nul || nul == p2 + pos)
            return false;       /* empty value */
        pos = (size_t)(nul - p2) + 1;
    }
    return pos == len;
}

/* Works on a copy: an invalid OACK must not disturb the handshake */
int stftp_client_finish(const struct stftp_hs *hs0, const char *value,
                        uint8_t *p2, size_t *p2len, struct stftp_session *s)
{
    uint8_t msg[STFTP_P2_PAD + 48], padded[STFTP_P2_PAD];
    uint8_t i2r[32] = { 0 }, r2i[32] = { 0 };
    struct stftp_hs hs;
    size_t len = 0, n = 0;
    int rv = -1;

    if (p2len)
        *p2len = 0;
    if (!hs0 || !value || !p2 || !p2len || !s)
        return -1;
    memcpy(&hs, hs0, sizeof hs);

    /* The wire format is exactly 128 decrypted bytes plus the Noise tag.
     * Check the length before decrypting into the fixed-size local buffer. */
    if (stftp_b64_decode(value, msg, sizeof msg, &len) ||
        len != STFTP_P2_PAD + 48 ||
        stftp_hs_read(&hs, msg, len, padded, &n) || n != STFTP_P2_PAD)
        goto out;

    /* Drop zero padding, but require the NUL following the last non-zero
     * byte.  In particular, an all-nonzero 128-byte payload is not a P2 with
     * an implicit terminator: accepting it would invent a 129th output byte. */
    for (n = STFTP_P2_PAD; n && !padded[n - 1]; n--)
        ;
    if (n == STFTP_P2_PAD)
        goto out;
    if (n && padded[n] != 0)
        goto out;
    if (!p2_valid(padded, n ? n + 1 : 0))
        goto out;
    if (n) {
        memcpy(p2, padded, n + 1);
        *p2len = n + 1;
    }

    stftp_hs_split(&hs, i2r, r2i);
    start_session(s, i2r, r2i);
    rv = 0;
out:
    crypto_wipe(&hs, sizeof hs);
    crypto_wipe(msg, sizeof msg);
    crypto_wipe(padded, sizeof padded);
    crypto_wipe(i2r, sizeof i2r);
    crypto_wipe(r2i, sizeof r2i);
    return rv;
}

const struct stftp_key *
stftp_server_request(struct stftp_hs *hs, const struct stftp_keytab *t,
                     uint16_t opcode, const char *value,
                     uint8_t *p1, size_t *p1len)
{
    uint8_t p[PROLOGUE_LEN], msg[9 + STFTP_MAX_P1 + 48];
    const struct stftp_key *k;
    size_t len = 0;

    if (p1len)
        *p1len = 0;
    if (!hs || !t || !value || !p1 || !p1len)
        return NULL;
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

int stftp_server_prepare(struct stftp_hs *hs)
{
    uint8_t e[32] = { 0 };
    int rv;

    if (!hs || hs->initiator)
        return -1;
    if (stftp_random(e, sizeof e)) {
        crypto_wipe(e, sizeof e);
        return -1;
    }
    rv = stftp_hs_prepare(hs, e);
    crypto_wipe(e, sizeof e);
    return rv;
}

int stftp_server_reply(struct stftp_hs *hs, const uint8_t *p2, size_t p2len,
                       char *value, struct stftp_session *s)
{
    uint8_t msg[STFTP_P2_PAD + 48], e[32] = { 0 };
    uint8_t i2r[32] = { 0 }, r2i[32] = { 0 }, padded[STFTP_P2_PAD] = { 0 };
    int prepared, rv = -1;

    /*
     * The answer always carries STFTP_P2_PAD bytes, so that its length does not
     * depend on the file or on the options granted. A non-empty P2 must end with
     * the terminator of a non-empty value, or the padding would be ambiguous.
     */
    if (!hs || !s || !value || (p2len && !p2) || p2len > STFTP_P2_PAD ||
        !p2_valid(p2, p2len))
        return -1;
    prepared = hs->msg2_prepared;
    if (!prepared && stftp_random(e, sizeof e))
        goto out;
    if (p2len)
        memcpy(padded, p2, p2len);
    if (stftp_hs_write(hs, prepared ? NULL : e, padded, STFTP_P2_PAD, msg) !=
        (size_t)sizeof msg)
        goto out;
    stftp_b64_encode(msg, sizeof msg, value);
    stftp_hs_split(hs, i2r, r2i);
    start_session(s, r2i, i2r);
    crypto_wipe(hs, sizeof *hs);
    rv = 0;
out:
    crypto_wipe(e, sizeof e);
    crypto_wipe(msg, sizeof msg);
    crypto_wipe(padded, sizeof padded);
    crypto_wipe(i2r, sizeof i2r);
    crypto_wipe(r2i, sizeof r2i);
    return rv;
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

/* Pointer ordering is only defined within one object.  Compare addresses as
 * integers and use subtraction so the range checks cannot overflow. */
static bool ranges_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;

    if (ap < bp)
        return (uintmax_t)(bp - ap) < (uintmax_t)an;
    return (uintmax_t)(ap - bp) < (uintmax_t)bn;
}

#ifdef STFTP_TEST
unsigned long stftp_seals;
#endif

/*
 * The nonce derives from the opcode and block number on the wire, so it must
 * never be given to the AEAD twice.  Sequences up to 63 behind the highest
 * one are tracked; anything older counts as used.  DATA and ACK have separate
 * nonce spaces even when their block numbers are equal.
 */
static bool seq_unused_op(const struct stftp_session *s, uint64_t seq,
                          uint16_t op)
{
    const struct stftp_seq_window *w = &s->tx_windows[op == OP_ACK];
    uint64_t back;

    if (seq > w->hi)
        return true;
    back = w->hi - seq;
    return back < STFTP_MAX_WINDOW && !(w->used >> back & 1);
}

static void seq_mark_op(struct stftp_session *s, uint64_t seq, uint16_t op)
{
    struct stftp_seq_window *w = &s->tx_windows[op == OP_ACK];

    if (seq > w->hi) {
        uint64_t ahead = seq - w->hi;

        w->used = ahead < STFTP_MAX_WINDOW ? w->used << ahead : 0;
        w->hi = seq;
    }
    w->used |= (uint64_t)1 << (w->hi - seq);
}

/* Only a successfully authenticated record is marked on the receive side. */
static bool seq_open_unused_op(const struct stftp_session *s, uint64_t seq,
                               uint16_t op)
{
    const struct stftp_seq_window *w = &s->rx_windows[op == OP_ACK];
    uint64_t back;

    if (seq > w->hi)
        return true;
    back = w->hi - seq;
    return back < STFTP_MAX_WINDOW && !(w->used >> back & 1);
}

static void seq_open_mark_op(struct stftp_session *s, uint64_t seq,
                             uint16_t op)
{
    struct stftp_seq_window *w = &s->rx_windows[op == OP_ACK];

    if (seq > w->hi) {
        uint64_t ahead = seq - w->hi;

        w->used = ahead < STFTP_MAX_WINDOW ? w->used << ahead : 0;
        w->hi = seq;
    }
    w->used |= (uint64_t)1 << (w->hi - seq);
}

/*
 * ChaCha20-Poly1305 (RFC 8439) over one record, with 4 bytes of associated
 * data.  Both back ends give the same bytes.  in == out is allowed.  A record
 * that does not authenticate leaves no plaintext behind.
 */
#ifdef STFTP_OPENSSL            /* ./configure --with-openssl */
/* Selecting the cipher costs more than a small record, so it is done once. */
static EVP_CIPHER_CTX *aead_ctx;

static void aead_forget(void)           /* wipes the last key */
{
    EVP_CIPHER_CTX_free(aead_ctx);
    aead_ctx = NULL;
}

static int aead_run(int enc, const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *ad, const uint8_t *in, uint8_t *out,
                    int len, uint8_t tag[STFTP_TAG])
{
    int n = 0, rv = -1;

    if (!aead_ctx) {
        aead_ctx = EVP_CIPHER_CTX_new();
        if (!aead_ctx || EVP_CipherInit_ex(aead_ctx, EVP_chacha20_poly1305(),
                                           NULL, NULL, NULL, enc) != 1) {
            aead_forget();
            return -1;
        }
    }
    if (EVP_CipherInit_ex(aead_ctx, NULL, NULL, key, nonce, enc) == 1 &&
        (enc || EVP_CIPHER_CTX_ctrl(aead_ctx, EVP_CTRL_AEAD_SET_TAG,
                                    STFTP_TAG, tag) == 1) &&
        EVP_CipherUpdate(aead_ctx, NULL, &n, ad, 4) == 1 &&
        (!len || EVP_CipherUpdate(aead_ctx, out, &n, in, len) == 1) &&
        EVP_CipherFinal_ex(aead_ctx, out + len, &n) == 1 &&
        (!enc || EVP_CIPHER_CTX_ctrl(aead_ctx, EVP_CTRL_AEAD_GET_TAG,
                                     STFTP_TAG, tag) == 1))
        rv = 0;
    if (rv && !enc && len)
        crypto_wipe(out, len);
    return rv;
}
#else
static void aead_forget(void)
{
}

static int aead_run(int enc, const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *ad, const uint8_t *in, uint8_t *out,
                    int len, uint8_t tag[STFTP_TAG])
{
    crypto_aead_ctx ctx;
    int rv = 0;

    crypto_aead_init_ietf(&ctx, key, nonce);
    if (enc)
        crypto_aead_write(&ctx, out, tag, ad, 4, in, len);
    else
        rv = crypto_aead_read(&ctx, out, tag, ad, 4, in, len);
    crypto_wipe(&ctx, sizeof ctx);
    return rv;
}
#endif

int stftp_seal(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12];
    uint64_t seq = 0;
    uint16_t op;

    if (!s || !s->active || !pkt || !out || len < 4 ||
        outsize < STFTP_TAG || len > INT_MAX - STFTP_TAG ||
        len + STFTP_TAG > outsize)
        return -1;
    if (o != in &&
        ranges_overlap(in, (size_t)len, o, (size_t)len + STFTP_TAG))
        return -1;              /* only disjoint or exact in-place buffers */
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        if ((op == OP_ACK && len != 4) ||
            seq_recover(s->tx_windows[op == OP_ACK].hi,
                        (in[2] << 8) | in[3], &seq) ||
            !seq_unused_op(s, seq, op))
            return -1;
        seq_mark_op(s, seq, op);
    } else if (op != OP_ERROR || s->err_len || s->err_sealed) {
        return -1;              /* one ERROR per session: its nonce (type, 0) is fixed */
    }
    record_nonce(nonce, op, seq);
    memcpy(o, in, 4);
    if (aead_run(1, s->ktx, nonce, o, in + 4, o + 4, len - 4, o + len))
        return -1;              /* the nonce stays used */
    if (op == OP_ERROR)
        s->err_sealed = true;
#ifdef STFTP_TEST
    stftp_seals++;
#endif
    return len + STFTP_TAG;
}

int stftp_open(struct stftp_session *s, const void *pkt, int len,
               void *out, int outsize)
{
    const uint8_t *in = pkt;
    uint8_t *o = out, nonce[12], tag[STFTP_TAG], header[4];
    uint64_t seq = 0;
    uint16_t op;
    int plen;
    bool duplicate = false;

    if (!s)
        return -1;
    s->rx_replay = false;
    if (!s->active || !pkt || !out || len < 4 + STFTP_TAG || outsize < 0)
        return -1;
    plen = len - STFTP_TAG;
    if (plen > outsize || plen > UINT16_MAX)
        return -1;
    if (o != in && ranges_overlap(in, (size_t)len, o, (size_t)plen))
        return -1;              /* only disjoint or exact in-place buffers */
    /* Preserve the authenticated header and tag for exact in-place use. */
    memcpy(tag, in + plen, STFTP_TAG);
    memcpy(header, in, sizeof header);
    op = (in[0] << 8) | in[1];
    if (op == OP_DATA || op == OP_ACK) {
        const struct stftp_seq_window *w = &s->rx_windows[op == OP_ACK];

        if (seq_recover(w->hi, (in[2] << 8) | in[3], &seq))
            return -1;
        if (!seq_open_unused_op(s, seq, op)) {
            /* Records outside the 64-entry window are not retransmissions
             * we can safely recover.  Inside it, authenticate first so a
             * damaged copy cannot be mistaken for a genuine retransmission. */
            if (seq <= w->hi && w->hi - seq >= STFTP_MAX_WINDOW)
                return -1;
            duplicate = true;
        }
    } else if (op != OP_ERROR || s->rx_err) {
        return -1;
    }
    if ((op == OP_DATA || op == OP_ACK) && ensure_replay(s))
        return -1;
    record_nonce(nonce, op, seq);
    if (aead_run(0, s->krx, nonce, in, in + 4, o + 4, plen - 4, tag))
        return -1;
    /* TFTP ACK has no payload.  Do not let an authenticated oversized or
     * extended ACK become a valid control packet after buffer truncation. */
    if (op == OP_ACK && plen != 4)
        return -1;
    if (o != in)
        memcpy(o, header, sizeof header);
    if (op == OP_ERROR) {
        s->rx_err = true;
        return plen;
    }
    {
        size_t space = op == OP_ACK ? STFTP_MAX_WINDOW : 0;
        uint8_t (*tags)[STFTP_TAG] = s->rx_tags + space;
        uint16_t *lens = s->rx_lens + space;
        size_t slot = (size_t)(seq % STFTP_MAX_WINDOW);

        if (duplicate) {
            /* A used nonce may only be reopened for the identical record.
             * The tag and plaintext length identify it without retaining
             * another full block buffer.  The plaintext is left in out for
             * stftp_deliver() to pass to the TFTP retransmission machinery. */
            if (lens[slot] != (uint16_t)plen ||
                crypto_verify16(tags[slot], tag))
                return -1;
            s->rx_replay = true;
            return -1;
        }
        seq_open_mark_op(s, seq, op);
        memcpy(tags[slot], tag, STFTP_TAG);
        lens[slot] = (uint16_t)plen;
    }
    return plen;
}

/* A sealed DATA or ACK record, kept for retransmission */
struct record {
    uint64_t seq;
    int len;
    uint8_t data[];
};

/*
 * The sealed form of a DATA or ACK packet: the kept record if this block
 * was sent before, else a new one.  The first record of a transfer sets the
 * slot size: no later DATA block is longer, and all ACKs are equal.
 */
const uint8_t *stftp_sealed_record(struct stftp_session *s,
                                   const uint8_t *pkt, int len, int *n)
{
    unsigned int window, i, wi;
    struct stftp_record_cache *c;
    struct record *r;
    uint64_t seq;

    if (!s || !s->active || !n || !pkt || len < 4 ||
        len > INT_MAX - STFTP_TAG)
        return NULL;
    window = s->window ? s->window : 1;
    if (window > STFTP_MAX_WINDOW || pkt[0] != 0 ||
        (pkt[1] != OP_DATA && pkt[1] != OP_ACK) ||
        (pkt[1] == OP_ACK && len != 4))
        return NULL;
    wi = pkt[1] == OP_ACK ? STFTP_WINDOW_ACK : STFTP_WINDOW_DATA;
    /* A negotiated window cannot change after either opcode cache exists. */
    for (i = 0; i < 2; i++) {
        if (s->caches[i].records &&
            (!s->caches[i].entries || window != s->caches[i].entries))
            return NULL;
    }
    c = &s->caches[wi];
    if (seq_recover(s->tx_windows[wi].hi, (pkt[2] << 8) | pkt[3], &seq))
        return NULL;
    if (!c->records) {
        size_t stride, bytes;

        if ((size_t)len > SIZE_MAX - sizeof *r - STFTP_TAG - 7)
            return NULL;
        stride = (sizeof *r + (size_t)len + STFTP_TAG + 7) & ~(size_t)7;
        if (stride < sizeof *r || stride - sizeof *r > INT_MAX ||
            stride > SIZE_MAX / window)
            return NULL;
        bytes = window * stride;
        c->records = calloc(window, stride);
        if (!c->records)
            return NULL;
        c->bytes = bytes;
        c->entries = window;
        c->stride = stride;
        c->slot = stride - sizeof *r;
    }
    r = (struct record *)(c->records + (seq % c->entries) * c->stride);
    if (!r->len || r->seq != seq) {
        int sealed;

        /* Check every condition which can make stftp_seal() fail before
         * touching the old slot.  stftp_seal() writes its output only after
         * those checks, so a refusal leaves the cached retransmission intact. */
        if (c->slot > (size_t)INT_MAX || c->slot < STFTP_TAG ||
            (size_t)len > c->slot - STFTP_TAG ||
            !seq_unused_op(s, seq, pkt[1]))
            return NULL;
        sealed = stftp_seal(s, pkt, len, r->data, (int)c->slot);
        if (sealed < 0)
            return NULL;
        r->seq = seq;
        r->len = sealed;
    }
    *n = r->len;
    return r->data;
}

#ifndef STFTP_EMBEDDED
int stftp_send(struct stftp_session *s, int fd, const void *pkt, int len,
               const struct sockaddr *sa, socklen_t salen)
{
    const uint8_t *p = pkt;
    int n = len;

    if (!s || !pkt || len < 0) {
        errno = EINVAL;
        return -1;
    }
    if (s->active) {
        if (len >= 4 && !p[0] && p[1] == OP_ERROR) {
            if (!s->err_len) {  /* never a second distinct ERROR */
                int plen = len, sealed;

                if (plen > (int)sizeof s->err - STFTP_TAG)
                    plen = sizeof s->err - STFTP_TAG;
                sealed = stftp_seal(s, pkt, plen, s->err, sizeof s->err);
                if (sealed < 0)
                    goto refused;
                s->err_len = sealed;
            }
            p = s->err;
            n = s->err_len;
        } else {
            p = stftp_sealed_record(s, pkt, len, &n);
            if (!p)
                goto refused;
        }
    }
    return sendto(fd, p, n, 0, sa, salen) == n ? len : -1;
refused:
    errno = EINVAL;
    return -1;
}

#endif /* !STFTP_EMBEDDED */

/* Large enough for any ERROR, and for control packets with a tiny blksize */
#define MIN_BLOCK 600

int stftp_reserve(struct stftp_session *s, size_t blksize)
{
    unsigned int window;
    size_t base, cap;
    uint8_t *rx;

    if (!s)
        return -1;
    window = s->window ? s->window : 1;
    if (window > STFTP_MAX_WINDOW || (s->cap && !s->rx) ||
        (!s->cap && s->rx))
        return -1;
    {
        unsigned int i;

        for (i = 0; i < 2; i++) {
            if (s->caches[i].records &&
                (!s->caches[i].entries || window != s->caches[i].entries))
                return -1;
        }
    }
    base = blksize > MIN_BLOCK ? blksize : MIN_BLOCK;
    if (base > (size_t)INT_MAX - (4 + STFTP_TAG))
        return -1;
    cap = base + 4 + STFTP_TAG;
    if (cap <= s->cap)
        return 0;
    rx = malloc(cap);
    if (!rx)
        return -1;
    if (s->cap) {
        crypto_wipe(s->rx, s->cap);
        free(s->rx);
    }
    s->rx = rx;
    s->cap = cap;
    return 0;
}

void stftp_end(struct stftp_session *s)
{
    aead_forget();
    if (!s)
        return;
    drop_cache(s);
    drop_replay(s);
    if (s->rx) {
        if (s->cap)
            crypto_wipe(s->rx, s->cap);
        free(s->rx);
    }
    crypto_wipe(s, sizeof *s);
}

/* A truncated datagram cannot be authenticated, so it is dropped */
int stftp_deliver(struct stftp_session *s, int len, void *out, int outsize)
{
    int n;

    if (!s)
        return -1;
    s->rx_replay = false;
    /* Every delivered record has a four-byte TFTP header.  Reject shorter
     * destinations before authentication: besides avoiding a partial
     * header, this keeps a zero/short buffer from consuming a nonce.  An
     * oversized DATA record with at least a header is still authenticated
     * and reported by its original length so tftp-xfer can reject it. */
    if (outsize < 4 || !out || !s->rx || len < 0 ||
        s->cap > (size_t)INT_MAX || (size_t)len > s->cap)
        return -1;
    n = stftp_open(s, s->rx, len, s->rx, s->cap);
    if (n < 0) {
        /* stftp_open() still rejects a repeated nonce as a new record, but
         * an identical authenticated retransmission must reach the TFTP
         * engine: it is what drives duplicate-data ACKs and out-of-order
         * recovery after a lost packet or ACK. */
        if (!s->rx_replay)
            return -1;
        n = len - STFTP_TAG;
    }
    if (n < outsize)
        outsize = n;
    if (outsize)
        memmove(out, s->rx, (size_t)outsize);
    /* Report oversized DATA as such; ACK is exactly four bytes and ERROR is
     * only displayed through its bounded formatter. */
    return (s->rx[1] == OP_DATA && !s->rx[0]) ? n : outsize;
}
