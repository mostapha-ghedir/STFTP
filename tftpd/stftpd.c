#include "config.h"
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include "stftpd.h"

static uint64_t *word;          /* shared with the workers */
static time_t *expiry;          /* listener only */
static uint32_t ticket;

static size_t cur;              /* this request's slot */
static uint64_t mine;           /* the value this process expects there */

int stftpd_slots_init(size_t nkeys)
{
    size_t n = nkeys * STFTPD_SLOTS;
    void *p = mmap(NULL, n * sizeof *word, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    expiry = calloc(n, sizeof *expiry);
    if (p == MAP_FAILED || !expiry)
        return -1;
    word = p;
    return 0;
}

void stftpd_slot_reserve(size_t key)
{
    size_t i, best = key * STFTPD_SLOTS;
    struct timespec ts = { 0, 0 };
    uint64_t old;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    for (i = best; i < (key + 1) * STFTPD_SLOTS; i++) {
        if (!__atomic_load_n(&word[i], __ATOMIC_SEQ_CST) ||
            expiry[i] <= ts.tv_sec) {
            best = i;
            break;
        }
        if (expiry[i] < expiry[best])
            best = i;
    }

    if (!++ticket)
        ticket = 1;
    mine = (uint64_t)ticket << 32;
    old = __atomic_exchange_n(&word[best], mine, __ATOMIC_SEQ_CST);

    /*
     * Terminate only a worker that is still half-open and younger than
     * its lifetime. An expired entry may name a dead process whose pid
     * has been reused, so it is simply overwritten.
     */
    if ((pid_t)(uint32_t)old > 0 && expiry[best] > ts.tv_sec)
        (void)kill((pid_t)(uint32_t)old, SIGTERM);

    expiry[best] = ts.tv_sec + STFTPD_HALF_OPEN;
    cur = best;
}

void stftpd_slot_release(void)
{
    uint64_t expected = mine;

    if (mine)
        (void)__atomic_compare_exchange_n(&word[cur], &expected, 0, 0,
                                          __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    mine = 0;
}

int stftpd_slot_register(void)
{
    uint64_t expected = mine;

    mine |= (uint32_t)getpid();
    if (!__atomic_compare_exchange_n(&word[cur], &expected, mine, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return -1;
    atexit(stftpd_slot_release);    /* errors and timeouts exit early */
    return 0;
}
