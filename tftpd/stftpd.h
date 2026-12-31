#ifndef STFTPD_H
#define STFTPD_H

/*
 * Half-open session slots: at most STFTPD_SLOTS per key, each living
 * STFTPD_HALF_OPEN seconds. The listener reserves a slot before fork();
 * when a key has none left, the oldest half-open worker is terminated.
 * There are enough slots for many devices sharing a key to start together;
 * requests already seen may hold only STFTPD_REPEATS of them.
 *
 * One shared word per slot holds (ticket << 32 | worker pid), 0 if free,
 * and changes only by compare-and-swap, so a worker that has proven its
 * client (or was evicted) can never be confused with a newer one. The
 * listener keeps a pidfd for each live worker; unlike kill(pid), this
 * cannot signal an unrelated process after the worker's PID is reused.
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define STFTPD_SLOTS     64     /* half-open sessions per key */
#define STFTPD_REPEATS   4      /* of which, started by a repeated request */
#define STFTPD_HALF_OPEN 15
#define STFTPD_SEEN      256    /* client ephemerals remembered per key */
#define STFTPD_ID        16     /* bytes of each that are compared */
#define STFTPD_SRC       20     /* family, port and address of a requester */

int stftpd_slots_init(size_t nkeys);
/*
 * Listener, before fork(). A client never reuses its ephemeral key, so a
 * second request with the same one is a retransmission or a replay. Such a
 * repeat never evicts anyone: it is dropped while a session it started from
 * the same address and port is half open, and otherwise gets a slot only if
 * one is free and repeats hold fewer than STFTPD_REPEATS. So a copy sent
 * first from elsewhere does not shut out the
 * original. The listener keeps the
 * last STFTPD_SEEN values of each key, in memory only, recording a value once
 * its worker has been forked.
 * Returns 0, -1 if no slot is available, 1 if the repeat is to be ignored.
 */
int stftpd_slot_reserve(size_t key, const uint8_t ephemeral[32],
                        const uint8_t source[STFTPD_SRC]);
void stftpd_slot_parent(pid_t pid);    /* listener, after fork */
int stftpd_slot_child_sync(void);      /* child, before request processing */
int stftpd_slot_register(void);         /* worker; -1 if already evicted */
void stftpd_slot_release(void);         /* worker: proven, or exiting */

#endif
