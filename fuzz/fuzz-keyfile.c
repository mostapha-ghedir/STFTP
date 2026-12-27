/* Key files: the server table and the client key file */
#include "common.h"
#include <unistd.h>
#include <fcntl.h>

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    static char path[64];
    struct stftp_keytab t = { 0 };
    uint8_t kid[8], psk[32];
    size_t i;
    int fd;

    if (!path[0])
        snprintf(path, sizeof path, "/dev/shm/stftp-fuzz-keys-%d", (int)getpid());
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 0;
    if (write(fd, d, n) != (ssize_t)n) { close(fd); return 0; }
    close(fd);
    if (!stftp_load_keys(path, &t)) {
        for (i = 0; i + 1 < t.count; i++)
            REQUIRE(memcmp(t.keys[i].kid, t.keys[i + 1].kid, 8) < 0);   /* sorted, no duplicates */
        for (i = 0; i < t.count; i++) {
            REQUIRE(t.keys[i].dir != NULL);
            REQUIRE(stftp_find_key(&t, t.keys[i].kid) == &t.keys[i]);
        }
        stftp_free_keys(&t);
    }
    stftp_load_client_key(path, kid, psk);
    return 0;
}
