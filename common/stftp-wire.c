#include "stftp-wire.h"

#include <string.h>

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int stftp_b64url_encode(const uint8_t *in, size_t inlen, char *out, size_t outsize) {
    size_t o = 0;
    for (size_t i = 0; i < inlen; i += 3) {
        uint32_t v = in[i] << 16;
        int rem = inlen - i;
        if (rem > 1) v |= in[i+1] << 8;
        if (rem > 2) v |= in[i+2];
        if (o + 5 > outsize) return -1;
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        if (rem > 1) out[o++] = b64[(v >> 6) & 63];
        if (rem > 2) out[o++] = b64[v & 63];
    }
    out[o] = '\0';
    return 0;
}

int stftp_b64url_decode(const char *in, uint8_t *out, size_t outsize, size_t *outlen) {
    size_t inlen = strlen(in);
    size_t o = 0;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < inlen; i++) {
        char c = in[i];
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '-') v = 62;
        else if (c == '_') v = 63;
        else return -1;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outsize) return -1;
            out[o++] = (uint8_t)((buf >> bits) & 0xff);
        }
    }
    *outlen = o;
    return 0;
}

int stftp_params_build(const char *filename, const char *mode,
                       const char **names, const char **values, int n,
                       uint8_t *buf, size_t *buflen) {
    size_t pos = 0;
    size_t fnlen = strlen(filename);
    if (pos + fnlen + 1 > *buflen) return -1;
    memcpy(buf + pos, filename, fnlen); pos += fnlen; buf[pos++] = '\0';
    size_t mlen = strlen(mode);
    if (pos + mlen + 1 > *buflen) return -1;
    memcpy(buf + pos, mode, mlen); pos += mlen; buf[pos++] = '\0';
    for (int i = 0; i < n; i++) {
        size_t nl = strlen(names[i]), vl = strlen(values[i]);
        if (pos + nl + 1 + vl + 1 > *buflen) return -1;
        memcpy(buf + pos, names[i], nl); pos += nl; buf[pos++] = '\0';
        memcpy(buf + pos, values[i], vl); pos += vl; buf[pos++] = '\0';
    }
    *buflen = pos;
    return 0;
}

int stftp_params_parse(const uint8_t *buf, size_t buflen,
                       char *filename, size_t fnsize,
                       char *mode, size_t modesize,
                       char **names, char **values, int *n, int maxn) {
    size_t pos = 0;
    /* filename */
    size_t flen = 0;
    while (pos < buflen && buf[pos] != '\0') {
        if (flen + 1 >= fnsize) return -1;
        filename[flen++] = (char)buf[pos++];
    }
    if (pos >= buflen) return -1;
    filename[flen] = '\0'; pos++;
    /* mode */
    size_t mlen = 0;
    while (pos < buflen && buf[pos] != '\0') {
        if (mlen + 1 >= modesize) return -1;
        mode[mlen++] = (char)buf[pos++];
    }
    if (pos >= buflen) return -1; /* need at least one option or terminator? P1 requires filename mode (name value)* */
    /* Actually P1: filename 0 mode 0 (name 0 value 0)*. After mode there may be zero or more pairs. */
    /* If we consumed the trailing zero of mode, pos is after it. Check if more data. */
    /* We already advanced past mode's null. Now parse pairs. */
    mode[mlen] = '\0';
    int count = 0;
    while (pos < buflen) {
        if (count >= maxn) return -1;
        /* name */
        size_t nlen = 0;
        char namebuf[256];
        while (pos < buflen && buf[pos] != '\0') {
            if (nlen + 1 >= sizeof(namebuf)) return -1;
            namebuf[nlen++] = (char)buf[pos++];
        }
        if (pos >= buflen) return -1;
        namebuf[nlen] = '\0'; pos++;
        /* value */
        size_t vlen = 0;
        char valbuf[256];
        while (pos < buflen && buf[pos] != '\0') {
            if (vlen + 1 >= sizeof(valbuf)) return -1;
            valbuf[vlen++] = (char)buf[pos++];
        }
        if (pos >= buflen) return -1;
        valbuf[vlen] = '\0'; pos++;
        names[count] = strdup(namebuf);
        values[count] = strdup(valbuf);
        count++;
    }
    *n = count;
    return 0;
}