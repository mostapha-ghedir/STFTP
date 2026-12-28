#ifndef STFTP_H
#define STFTP_H

/* S-TFTP, see docs/S-TFTP.md */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#ifndef STFTP_EMBEDDED               /* firmware: no sockets, no files */
#include <sys/socket.h>
#endif
#include "stftp-noise.h"

#define STFTP_TAG       16
#define STFTP_MAX_WINDOW 64
#define STFTP_MAX_P1    315
#define STFTP_MAX_P2    400
#define STFTP_P2_PAD    128     /* every P2 is zero-padded to this length on the wire */
#define STFTP_MAX_VALUE 640     /* base64url text including NUL */
#define STFTP_MAX_WIRE  (65464 + 4 + STFTP_TAG)

struct stftp_key {
    uint8_t kid[8];
    uint8_t psk[32];
    bool rd, wr;
    char *dir;
    uintmax_t max_size;
};

struct stftp_keytab {
    struct stftp_key *keys;     /* sorted by kid */
    size_t count;
};

struct stftp_session {
    uint8_t ktx[32], krx[32];
    uint64_t tx_hi, rx_hi;      /* highest sequence numbers seen */
    uint64_t tx_sealed;         /* bit i: sequence tx_hi - i was sealed */
    uint64_t rx_open;           /* bit i: sequence rx_hi - i was opened */
    bool rx_err;                /* the receive ERROR nonce was used */
    bool active;
    uint8_t *rx;                /* receive buffer, see stftp_reserve() */
    size_t cap;
    unsigned int window;        /* negotiated windowsize; 0 means 1 */
    uint8_t *cache;             /* the last window of sealed records */
    size_t slot, stride;        /* record capacity and size of a slot */
    size_t cache_size;          /* allocated cache bytes, for secure wiping */
    unsigned int cache_window;  /* slots actually allocated in cache */
    int err_len;                /* the single ERROR packet, if sent */
    bool err_sealed;            /* an ERROR was sealed: its nonce is used */
    uint8_t err[600];
};

#ifdef STFTP_TEST
extern unsigned long stftp_seals;   /* number of AEAD encryptions */
extern void (*stftp_test_rng)(void *, size_t);  /* replaces the random source */
#endif

int stftp_random(void *, size_t);
#ifndef STFTP_EMBEDDED
int stftp_load_keys(const char *path, struct stftp_keytab *);
void stftp_free_keys(struct stftp_keytab *);
int stftp_load_client_key(const char *path, uint8_t kid[8], uint8_t psk[32]);
#endif /* !STFTP_EMBEDDED */
const struct stftp_key *stftp_find_key(const struct stftp_keytab *,
                                       const uint8_t kid[8]);

size_t stftp_b64_encode(const uint8_t *, size_t, char *);
int stftp_b64_decode(const char *, uint8_t *, size_t max, size_t *len);

/* Client: build the request option value, then process the OACK value */
int stftp_client_request(struct stftp_hs *, const uint8_t kid[8],
                         const uint8_t psk[32], uint16_t opcode,
                         const uint8_t *p1, size_t p1len, char *value);
int stftp_client_finish(const struct stftp_hs *, const char *value,
                        uint8_t *p2, size_t *p2len, struct stftp_session *);
/* Server: authenticate a request, then answer it */
const struct stftp_key *
stftp_server_request(struct stftp_hs *, const struct stftp_keytab *,
                     uint16_t opcode, const char *value,
                     uint8_t *p1, size_t *p1len);
int stftp_server_reply(struct stftp_hs *, const uint8_t *p2, size_t p2len,
                       char *value, struct stftp_session *);

/*
 * Record layer. Packets are in wire form (network byte order). A session
 * must be zeroed before its first use. stftp_seal() encrypts a nonce once
 * only; retransmissions go through stftp_send(), which keeps the records.
 */
int stftp_seal(struct stftp_session *, const void *, int, void *, int);
/* Open a record once.  Successfully decrypted DATA/ACK nonces are tracked
 * in a 64-entry receive window; repeats and records older than that window
 * are rejected.  The fixed ERROR nonce can be opened only once. */
int stftp_open(struct stftp_session *, const void *, int, void *, int);
/* sendto() that seals if the session is active; returns len or -1 */
/*
 * The sealed form of a DATA or ACK packet, kept for retransmission: the stored record if this
 * block was sent before, else a new one (NULL if refused). For transports without sockets.
 */
const uint8_t *stftp_sealed_record(struct stftp_session *, const uint8_t *pkt, int len, int *n);

#ifndef STFTP_EMBEDDED
int stftp_send(struct stftp_session *, int fd, const void *, int len,
               const struct sockaddr *, socklen_t);
#endif
/* Allocate the receive buffer for this blksize; 0 on success */
int stftp_reserve(struct stftp_session *, size_t blksize);
/* Wipe and free the buffers, kept records and keys */
void stftp_end(struct stftp_session *);
/*
 * Open the datagram of len bytes received into s->rx, in place, and copy it
 * to out; returns its length, or -1 to drop it.
 */
int stftp_deliver(struct stftp_session *, int len, void *out, int outsize);
void stftp_wipe(void *, size_t);

#endif
