/* Boundary tests for TFTP error-packet formatting. */
#include "config.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tftpsubs.h"

static int failed;

static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failed |= !ok;
}

static void one(int n, int code, const unsigned char *body, size_t body_len,
                const char *name, const char *want)
{
    unsigned char *buf = malloc(n ? (size_t)n : 1);
    struct tftphdr *tp = (struct tftphdr *)buf;
    char *s;
    size_t copy;

    if (!buf)
        exit(2);
    memset(buf, 0x41, (size_t)n);
    if (n >= 2) {
        tp->th_opcode = htons(ERROR);
        if (n >= 4)
            tp->th_code = htons((uint16_t)code);
    }
    copy = body_len < (size_t)(n > 4 ? n - 4 : 0) ? body_len :
           (size_t)(n > 4 ? n - 4 : 0);
    if (copy)
        memcpy(buf + 4, body, copy);
    s = errpkt_to_string(tp, n);
    check(name, s && !strcmp(s, want));
    if (s && strcmp(s, want))
        printf("     got: %s\n     want: %s\n", s, want);
    free(s);
    free(buf);
}

int main(void)
{
    static const unsigned char a[] = { 'A' };
    static const unsigned char az[] = { 'A', 0 };
    static const unsigned char ab[] = { 'A', 'B' };
    static const unsigned char ctrl[] = { 1, 'B', 0 };
    char *s;

    s = errpkt_to_string(NULL, 10);
    check("NULL packet", s && !strcmp(s, "packet too short"));
    free(s);
    check("INT_MIN error formatting", !strcmp(error_msg(INT_MIN), "unknown error"));
    one(0, 0, NULL, 0, "null-length packet", "packet too short");
    one(2, 0, NULL, 0, "two-byte ERROR", "error packet too short");
    one(3, 0, NULL, 0, "three-byte ERROR", "error packet too short");
    one(4, 99, NULL, 0, "empty ERROR message", "unknown error 99: (no message)");
    one(5, 99, a, sizeof a, "unterminated one-byte ERROR",
        "unknown error 99: A...");
    one(6, 1, az, sizeof az, "NUL-terminated ERROR", "file not found: A");
    one(6, 99, ab, sizeof ab, "unterminated two-byte ERROR",
        "unknown error 99: AB...");
    one(7, 99, ctrl, sizeof ctrl, "control-character ERROR",
        "unknown error 99: (no message)...");
    puts(failed ? "SOME TESTS FAILED" : "ALL ERROR BOUNDARY TESTS PASSED");
    return failed;
}
