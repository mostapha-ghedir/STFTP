#include "stftp-wire.h"

#include <stdlib.h>
#include <string.h>

static const char b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int stftp_b64url_encode(const uint8_t *in, size_t inlen, char *out, size_t outsize)
{
    size_t groups = inlen / 3, rem = inlen % 3;
    size_t chars, needed, i, o = 0;

    if (!out || (!in && inlen) || groups > ((size_t)-1 - 1) / 4)
        return -1;
    chars = groups * 4;
    if (rem) {
        size_t tail = rem + 1;

        if (chars > (size_t)-1 - tail)
            return -1;
        chars += tail;
    }
    if (chars == (size_t)-1)
        return -1;
    needed = chars + 1;                 /* encoded bytes plus NUL */
    if (outsize < needed)
        return -1;

    for (i = 0; i < inlen; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t left = inlen - i;

        if (left > 1)
            v |= (uint32_t)in[i + 1] << 8;
        if (left > 2)
            v |= in[i + 2];
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        if (left > 1)
            out[o++] = b64[(v >> 6) & 63];
        if (left > 2)
            out[o++] = b64[v & 63];
    }
    out[o] = '\0';
    return 0;
}

int stftp_b64url_decode(const char *in, uint8_t *out, size_t outsize,
                        size_t *outlen)
{
    size_t inlen, o = 0;
    uint32_t acc = 0;
    int bits = 0;

    if (!outlen)
        return -1;
    *outlen = 0;
    if (!in || (!out && outsize))
        return -1;
    inlen = strlen(in);

    for (size_t i = 0; i < inlen; i++) {
        char c = in[i];
        int v;

        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= 'a' && c <= 'z')
            v = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            v = c - '0' + 52;
        else if (c == '-')
            v = 62;
        else if (c == '_')
            v = 63;
        else
            return -1;

        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outsize)
                return -1;
            out[o++] = (uint8_t)(acc >> bits);
            if (bits)
                acc &= (1u << bits) - 1;
            else
                acc = 0;
        }
    }

    /* One leftover character is impossible in unpadded base64url, and
     * unused high bits must be zero for the encoding to be canonical. */
    if (bits >= 6 || (bits && (acc & ((1u << bits) - 1))))
        return -1;
    *outlen = o;
    return 0;
}

static int params_add(size_t *pos, size_t len)
{
    if (len == (size_t)-1 || *pos > (size_t)-1 - (len + 1))
        return -1;
    *pos += len + 1;
    return 0;
}

/* The complete size has already been checked by stftp_params_build(). */
static void params_put(uint8_t *buf, size_t *pos, const char *s)
{
    size_t len = strlen(s);

    if (len)
        memcpy(buf + *pos, s, len);
    *pos += len;
    buf[*pos] = '\0';
    (*pos)++;
}

int stftp_params_build(const char *filename, const char *mode,
                       const char **names, const char **values, int n,
                       uint8_t *buf, size_t *buflen)
{
    size_t pos = 0, capacity;

    if (!buflen || !filename || !mode || n < 0 || (n && (!names || !values)))
        return -1;
    capacity = *buflen;
    if ((!buf && capacity) || params_add(&pos, strlen(filename)) ||
        params_add(&pos, strlen(mode)))
        return -1;
    for (int i = 0; i < n; i++) {
        if (!names[i] || !values[i] || params_add(&pos, strlen(names[i])) ||
            params_add(&pos, strlen(values[i])))
            return -1;
    }
    if (pos > capacity || (!buf && pos))
        return -1;

    pos = 0;
    params_put(buf, &pos, filename);
    params_put(buf, &pos, mode);
    for (int i = 0; i < n; i++) {
        params_put(buf, &pos, names[i]);
        params_put(buf, &pos, values[i]);
    }
    *buflen = pos;
    return 0;
}

static int params_field(const uint8_t *buf, size_t buflen, size_t *pos,
                        size_t *len)
{
    const uint8_t *nul;

    if (*pos >= buflen)
        return -1;
    nul = memchr(buf + *pos, '\0', buflen - *pos);
    if (!nul)
        return -1;
    *len = (size_t)(nul - (buf + *pos));
    *pos = (size_t)(nul - buf) + 1;
    return 0;
}

static char *params_strdup(const uint8_t *p, size_t len)
{
    char *s;

    if (len == (size_t)-1)
        return NULL;
    s = malloc(len + 1);
    if (!s)
        return NULL;
    if (len)
        memcpy(s, p, len);
    s[len] = '\0';
    return s;
}

int stftp_params_parse(const uint8_t *buf, size_t buflen,
                       char *filename, size_t fnsize,
                       char *mode, size_t modesize,
                       char **names, char **values, int *n, int maxn)
{
    size_t pos = 0, flen, mlen, len;
    int count = 0, made = 0;

    if (!n)
        return -1;
    *n = 0;
    if (!buf || !filename || !mode || !fnsize || !modesize || maxn < 0 ||
        (maxn && (!names || !values)) ||
        params_field(buf, buflen, &pos, &flen) || flen >= fnsize ||
        params_field(buf, buflen, &pos, &mlen) || mlen >= modesize)
        return -1;

    /* Validate the complete (name 0 value 0)* tail before allocating. */
    while (pos < buflen) {
        if (count >= maxn || params_field(buf, buflen, &pos, &len) ||
            params_field(buf, buflen, &pos, &len))
            return -1;
        count++;
    }

    memcpy(filename, buf, flen);
    filename[flen] = '\0';
    memcpy(mode, buf + flen + 1, mlen);
    mode[mlen] = '\0';

    pos = flen + mlen + 2;
    for (int i = 0; i < count; i++) {
        size_t name_pos = pos, value_pos, name_len, value_len;
        char *name_copy, *value_copy;

        if (params_field(buf, buflen, &pos, &name_len))
            goto fail;
        value_pos = pos;
        if (params_field(buf, buflen, &pos, &value_len))
            goto fail;
        name_copy = params_strdup(buf + name_pos, name_len);
        if (!name_copy)
            goto fail;
        value_copy = params_strdup(buf + value_pos, value_len);
        if (!value_copy) {
            free(name_copy);
            goto fail;
        }
        names[i] = name_copy;
        values[i] = value_copy;
        made++;
    }
    *n = count;
    return 0;

fail:
    for (int i = 0; i < made; i++) {
        free(names[i]);
        free(values[i]);
        names[i] = values[i] = NULL;
    }
    return -1;
}
