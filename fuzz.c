/* libFuzzer harness for the network-facing functions of stftp.c */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "stftp.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    static struct stftp_key k;
    static struct stftp_keytab tab = { &k, 1 };
    if (n < 1) return 0;
    int mode = d[0] % 3; d++; n--;
    char *s = malloc(n + 1); memcpy(s, d, n); s[n] = 0;   /* option value */
    struct stftp_hs hs; uint8_t out[1024]; size_t len;
    if (mode == 0) {
        stftp_server_request(&hs, &tab, 1, s, out, &len);
    } else if (mode == 1) {
        struct stftp_session cs = {0}; char v[1024];
        stftp_client_request(&hs, k.kid, k.psk, 1, (const uint8_t *)"f\0octet", 8, v);
        stftp_client_finish(&hs, s, out, &len, &cs);
    } else {
        struct stftp_session ss; memset(&ss, 0, sizeof ss); ss.active = 1;
        uint8_t *in = malloc(n ? n : 1); memcpy(in, d, n);
        stftp_open(&ss, in, n, out, sizeof out);
        free(in);
    }
    free(s);
    return 0;
}
