#include "config.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include "stftpd.h"

static uint64_t *word;          /* shared with the workers */
static time_t *expiry;          /* listener only */
static int *worker_pidfd;       /* listener only: one pidfd per slot */
static size_t slot_count;
static uint32_t ticket;

static size_t cur;              /* this request's slot */
static uint64_t mine;           /* the value this process expects there */

#if defined(__linux__) && defined(SYS_pidfd_open) && \
    defined(SYS_pidfd_send_signal)
#define STFTPD_HAVE_PIDFD 1
#endif

static int slot_pidfd_open(pid_t pid)
{
#ifdef STFTPD_HAVE_PIDFD
    return (int)syscall(SYS_pidfd_open, pid, 0);
#else
    (void)pid;
    errno = ENOSYS;
    return -1;
#endif
}

static void slot_pidfd_terminate(int fd)
{
#ifdef STFTPD_HAVE_PIDFD
    if (fd >= 0)
        (void)syscall(SYS_pidfd_send_signal, fd, SIGTERM, NULL, 0);
#else
    (void)fd;
#endif
}

/* Called only in a child after fork, or while reinitializing the listener. */
static void slot_pidfds_close(void)
{
    size_t i;

    if (worker_pidfd) {
        for (i = 0; i < slot_count; i++) {
            if (worker_pidfd[i] >= 0)
                close(worker_pidfd[i]);
            worker_pidfd[i] = -1;
        }
    }
}

/* Listener only: a ring of accepted ephemerals per key, and one per slot */
static uint8_t (*seen)[STFTPD_ID], (*slot_id)[STFTPD_ID + STFTPD_SRC];
static unsigned char *slot_repeat;
static uint16_t *seen_next;
static uint8_t pending_id[STFTPD_ID];
static size_t pending_key;
static int pending;

static void seen_clear(void)
{
    free(seen);
    free(slot_id);
    free(slot_repeat);
    free(seen_next);
    seen = NULL;
    slot_id = NULL;
    slot_repeat = NULL;
    seen_next = NULL;
    pending = 0;
}

static int recently_seen(size_t key, const uint8_t ephemeral[32])
{
    size_t i;

    for (i = 0; i < STFTPD_SEEN; i++)
        if (!memcmp(seen[key * STFTPD_SEEN + i], ephemeral, STFTPD_ID))
            return 1;
    return 0;
}

static void seen_commit(void)
{
    if (!pending)
        return;
    memcpy(seen[pending_key * STFTPD_SEEN + seen_next[pending_key]],
           pending_id, STFTPD_ID);
    seen_next[pending_key] = (seen_next[pending_key] + 1) % STFTPD_SEEN;
    pending = 0;
}

static void slots_clear(void)
{
    slot_pidfds_close();
    seen_clear();
    free(worker_pidfd);
    free(expiry);
    if (word)
        (void)munmap(word, slot_count * sizeof *word);
    worker_pidfd = NULL;
    expiry = NULL;
    word = NULL;
    slot_count = 0;
    cur = 0;
    mine = 0;
}

int stftpd_slots_init(size_t nkeys)
{
    size_t n, i;
    void *p;

    slots_clear();
    if (nkeys > SIZE_MAX / (STFTPD_SEEN * STFTPD_ID)) {
        errno = EOVERFLOW;
        return -1;
    }
    n = nkeys * STFTPD_SLOTS;
    if (!n || n > SIZE_MAX / sizeof *word ||
        n > SIZE_MAX / sizeof *expiry || n > SIZE_MAX / sizeof *worker_pidfd) {
        errno = EOVERFLOW;
        return -1;
    }

    p = mmap(NULL, n * sizeof *word, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return -1;
    expiry = calloc(n, sizeof *expiry);
    worker_pidfd = malloc(n * sizeof *worker_pidfd);
    if (!expiry || !worker_pidfd) {
        int saved_errno = errno;

        munmap(p, n * sizeof *word);
        free(expiry);
        free(worker_pidfd);
        expiry = NULL;
        worker_pidfd = NULL;
        errno = saved_errno;
        return -1;
    }
    seen = calloc(nkeys, STFTPD_SEEN * STFTPD_ID);
    slot_id = calloc(n, sizeof *slot_id);
    slot_repeat = calloc(n, 1);
    seen_next = calloc(nkeys, sizeof *seen_next);
    if (!seen || !slot_id || !slot_repeat || !seen_next) {
        int saved_errno = errno;

        seen_clear();
        munmap(p, n * sizeof *word);
        free(expiry);
        free(worker_pidfd);
        expiry = NULL;
        worker_pidfd = NULL;
        errno = saved_errno;
        return -1;
    }
    word = p;
    slot_count = n;
    for (i = 0; i < n; i++)
        worker_pidfd[i] = -1;
    ticket = 0;
    cur = 0;
    mine = 0;
    return 0;
}

/*
 * Reserve a slot before fork().  A live slot is replaced only when its
 * pidfd is available; otherwise the request is refused rather than risking
 * both an unbounded worker count and a signal to a recycled PID.
 */
int stftpd_slot_reserve(size_t key, const uint8_t ephemeral[32],
                        const uint8_t source[STFTPD_SRC])
{
    size_t i, best, first, repeats = 0;
    int repeat;
    struct timespec ts = { 0, 0 };
    uint64_t old, expected;

    if (key >= slot_count / STFTPD_SLOTS)
        return -1;
    first = key * STFTPD_SLOTS;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);

    pending = 0;
    repeat = recently_seen(key, ephemeral);
    for (i = first; repeat && i < first + STFTPD_SLOTS; i++) {
        if (!__atomic_load_n(&word[i], __ATOMIC_SEQ_CST) ||
            expiry[i] <= ts.tv_sec)
            continue;
        if (!memcmp(slot_id[i], ephemeral, STFTPD_ID) &&
            !memcmp(slot_id[i] + STFTPD_ID, source, STFTPD_SRC))
            return 1;           /* Its worker retransmits its own reply. */
        repeats += slot_repeat[i];
    }
    if (repeats >= STFTPD_REPEATS)
        return 1;

    if (!++ticket)
        ticket = 1;
    mine = (uint64_t)ticket << 32;

    for (;;) {
        best = slot_count;
        for (i = first; i < first + STFTPD_SLOTS; i++) {
            uint64_t w = __atomic_load_n(&word[i], __ATOMIC_SEQ_CST);

            if (!w) {
                best = i;       /* A released slot is always reusable. */
                break;
            }
            if (repeat || worker_pidfd[i] < 0)
                continue;       /* May not, or cannot safely, terminate it. */
            if (best == slot_count || expiry[i] < expiry[best])
                best = i;
        }
        if (best == slot_count) {
            mine = 0;           /* No slot; do not fork another worker. */
            return repeat ? 1 : -1;
        }

        old = __atomic_load_n(&word[best], __ATOMIC_SEQ_CST);
        expected = old;
        if (!__atomic_compare_exchange_n(&word[best], &expected, mine, 0,
                                         __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;           /* A worker registered or released concurrently. */

        if (old && worker_pidfd[best] >= 0)
            slot_pidfd_terminate(worker_pidfd[best]);
        if (worker_pidfd[best] >= 0) {
            close(worker_pidfd[best]);
            worker_pidfd[best] = -1;
        }
        expiry[best] = ts.tv_sec + STFTPD_HALF_OPEN;
        memcpy(slot_id[best], ephemeral, STFTPD_ID);
        memcpy(slot_id[best] + STFTPD_ID, source, STFTPD_SRC);
        slot_repeat[best] = (unsigned char)repeat;
        if (!repeat) {
            memcpy(pending_id, ephemeral, STFTPD_ID);
            pending_key = key;
            pending = 1;
        }
        cur = best;
        return 0;
    }
}

/*
 * The child waits for the registered PID before doing any request work.
 * Thus this pidfd_open() is made while that child is known to be alive;
 * a pidfd remains tied to the original process even after PID reuse.
 */
void stftpd_slot_parent(pid_t pid)
{
    uint64_t expected = mine;
    uint64_t registered = mine | (uint32_t)pid;
    int pfd;

    seen_commit();              /* the fork succeeded */
    if (!mine || cur >= slot_count)
        return;
    pfd = slot_pidfd_open(pid);
    if (pfd < 0 && errno == ESRCH) {
        /* The child could not have passed its synchronization point. */
        if (__atomic_compare_exchange_n(&word[cur], &expected, 0, 0,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            mine = 0;
        return;
    }
    if (pfd >= 0) {
        if (worker_pidfd[cur] >= 0)
            close(worker_pidfd[cur]);
        worker_pidfd[cur] = pfd;
    }
    if (!__atomic_compare_exchange_n(&word[cur], &expected, registered, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        if (pfd >= 0) {
            close(pfd);
            worker_pidfd[cur] = -1;
        }
    }
}

/* Wait until the listener has registered this child's PID in the slot. */
int stftpd_slot_child_sync(void)
{
    struct timespec delay = { 0, 10 * 1000 * 1000 };
    struct timespec deadline, now;
    pid_t pid = getpid();

    if (!mine || cur >= slot_count || clock_gettime(CLOCK_MONOTONIC, &deadline))
        return -1;
    deadline.tv_sec += STFTPD_HALF_OPEN;
    for (;;) {
        uint64_t w = __atomic_load_n(&word[cur], __ATOMIC_SEQ_CST);

        if (!w || (w >> 32) != (mine >> 32))
            return -1;
        if ((uint32_t)w == (uint32_t)pid) {
            /* Do not retain other workers' pidfds in this child. */
            slot_pidfds_close();
            return 0;
        }
        if ((uint32_t)w)
            return -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec >= deadline.tv_sec)
            return -1;
        (void)nanosleep(&delay, NULL);
    }
}

int stftpd_slot_register(void)
{
    uint64_t registered = mine | (uint32_t)getpid();
    uint64_t expected = mine;

    if (!mine || cur >= slot_count)
        return -1;
    /* The listener normally registers the PID before releasing the child. */
    if (__atomic_load_n(&word[cur], __ATOMIC_SEQ_CST) != registered &&
        !__atomic_compare_exchange_n(&word[cur], &expected, registered, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return -1;
    atexit(stftpd_slot_release);    /* errors and timeouts exit early */
    return 0;
}

void stftpd_slot_release(void)
{
    uint64_t expected = mine | (uint32_t)getpid();

    if (mine && cur < slot_count)
        (void)__atomic_compare_exchange_n(&word[cur], &expected, 0, 0,
                                          __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    mine = 0;
}
