/* Firmware side of the shared record/handshake code (common/stftp.c, built with -DSTFTP_EMBEDDED).
   The size benchmark never calls it; a product must supply a real random source here. */
#include <stddef.h>
#include <stdint.h>
int stftp_random(void *buf, size_t len)
{
    (void)buf; (void)len;
    return -1;                  /* refuse: no entropy source in the benchmark */
}
