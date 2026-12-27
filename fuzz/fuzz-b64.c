/* base64url: decode never overflows, accepts only the canonical form, round-trips */
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    uint8_t out[512], back[512];
    char text[1024], *in;
    size_t len = 0, max, enc;

    if (n < 2) return 0;
    max = d[0] % 512; d++; n--;
    in = malloc(n + 1); memcpy(in, d, n); in[n] = 0;
    if (!stftp_b64_decode(in, out, max, &len)) {
        REQUIRE(len <= max);
        enc = stftp_b64_encode(out, len, text);
        REQUIRE(enc == strlen(in) && !strcmp(text, in));     /* canonical only */
    }
    if (n <= 512) {
        enc = stftp_b64_encode(d, n, text);
        REQUIRE(!stftp_b64_decode(text, back, sizeof back, &len));
        REQUIRE(len == n && !memcmp(back, d, n));
    }
    free(in);
    return 0;
}
