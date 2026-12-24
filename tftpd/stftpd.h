#ifndef STFTPD_H
#define STFTPD_H

/*
 * Half-open session slots, shared between the listener and its forked
 * workers: at most STFTPD_SLOTS per key, each expiring after 15 s.
 */

#include <stddef.h>
#include <stdint.h>

#define STFTPD_SLOTS    4
#define STFTPD_HALF_OPEN 15

int stftpd_slots_init(size_t nkeys);
int64_t *stftpd_slot_claim(size_t key);     /* NULL if the key is full */
void stftpd_slot_release(int64_t *);

#endif
