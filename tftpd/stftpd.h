#ifndef STFTPD_H
#define STFTPD_H

/*
 * Half-open session slots: at most STFTPD_SLOTS per key, each living
 * STFTPD_HALF_OPEN seconds. The listener reserves a slot before fork();
 * when a key has none left, the oldest half-open worker is terminated.
 *
 * One shared word per slot holds (ticket << 32 | worker pid), 0 if free,
 * and changes only by compare-and-swap, so a worker that has proven its
 * client (or was evicted) can never be confused with a newer one. The
 * listener keeps a pidfd for each live worker; unlike kill(pid), this
 * cannot signal an unrelated process after the worker's PID is reused.
 */

#include <stddef.h>
#include <sys/types.h>

#define STFTPD_SLOTS     4
#define STFTPD_HALF_OPEN 15

int stftpd_slots_init(size_t nkeys);
int stftpd_slot_reserve(size_t key);   /* listener, before fork(); -1 if full */
void stftpd_slot_parent(pid_t pid);    /* listener, after fork */
int stftpd_slot_child_sync(void);      /* child, before request processing */
int stftpd_slot_register(void);         /* worker; -1 if already evicted */
void stftpd_slot_release(void);         /* worker: proven, or exiting */

#endif
