#ifndef STFTP_WIRE_H
#define STFTP_WIRE_H

#include <stddef.h>
#include <stdint.h>

int stftp_b64url_encode(const uint8_t *in, size_t inlen, char *out, size_t outsize);
int stftp_b64url_decode(const char *in, uint8_t *out, size_t outsize, size_t *outlen);

int stftp_params_build(const char *filename, const char *mode,
                       const char **names, const char **values, int n,
                       uint8_t *buf, size_t *buflen);
int stftp_params_parse(const uint8_t *buf, size_t buflen,
                       char *filename, size_t fnsize,
                       char *mode, size_t modesize,
                       char **names, char **values, int *n, int maxn);

#endif