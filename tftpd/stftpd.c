#include "config.h"
#include <time.h>
#include <sys/mman.h>
#include "stftpd.h"

static int64_t *slots;

int stftpd_slots_init(size_t nkeys)
{
    void *p = mmap(NULL, nkeys * STFTPD_SLOTS * sizeof *slots,
                   PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return -1;
    slots = p;
    return 0;
}

int64_t *stftpd_slot_claim(size_t key)
{
    struct timespec ts;
    int i;

    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return NULL;
    for (i = 0; i < STFTPD_SLOTS; i++) {
        int64_t *s = &slots[key * STFTPD_SLOTS + i];
        int64_t old = __atomic_load_n(s, __ATOMIC_SEQ_CST);

        if (old <= ts.tv_sec &&
            __atomic_compare_exchange_n(s, &old, ts.tv_sec + STFTPD_HALF_OPEN,
                                        0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return s;
    }
    return NULL;
}

void stftpd_slot_release(int64_t *s)
{
    if (s)
        __atomic_store_n(s, 0, __ATOMIC_SEQ_CST);
}
