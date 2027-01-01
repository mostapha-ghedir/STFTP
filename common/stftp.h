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
#define STFTP_MAX_P1    312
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

enum stftp_window_index {
    STFTP_WINDOW_DATA = 0,
    STFTP_WINDOW_ACK = 1
};

/* DATA and ACK have independent sequence/replay windows even though their
 * wire block numbers use the same 16-bit representation. */
struct stftp_seq_window {
    uint64_t hi;                /* highest sequence number seen */
    uint64_t used;              /* bit i: sequence hi - i was used */
};

/* One bounded cache per opcode.  The allocation size is recorded separately
 * from the negotiated window so cleanup always wipes the actual allocation. */
struct stftp_record_cache {
    uint8_t *records;
    size_t bytes;
    size_t slot, stride;
    unsigned int entries;
};

struct stftp_session {
    uint8_t ktx[32], krx[32];
    struct stftp_seq_window tx_windows[2], rx_windows[2];
    bool rx_err;                /* the receive ERROR nonce was used */
    bool rx_replay;             /* authenticated identical retransmission */
    bool active;
    uint8_t *rx;                /* receive buffer, see stftp_reserve() */
    size_t cap;
    unsigned int window;        /* negotiated windowsize; 0 means 1 */
    struct stftp_record_cache caches[2];
    int err_len;                /* the single ERROR packet, if sent */
    bool err_sealed;            /* an ERROR was sealed: its nonce is used */
    uint8_t err[600];
    /* Tags and lengths identify byte-identical DATA/ACK retransmissions.
     * Two bounded 64-entry windows (DATA and ACK) are allocated on demand;
     * keeping them inline would make every session several KB larger. */
    uint8_t (*rx_tags)[STFTP_TAG];
    uint16_t *rx_lens;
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

/* Client: build the request option value, then process the OACK value.
 * The OACK must contain exactly 128 decrypted P2 bytes.  After removing
 * zero padding, P2 must be empty or contain non-empty name/value pairs with
 * a terminating NUL; malformed input returns -1, leaves the output length
 * at zero, and does not activate the session. */
int stftp_client_request(struct stftp_hs *, const uint8_t kid[8],
                         const uint8_t psk[32], uint16_t opcode,
                         const uint8_t *p1, size_t p1len, char *value);
int stftp_client_finish(const struct stftp_hs *, const char *value,
                        uint8_t *p2, size_t *p2len, struct stftp_session *);
/* Server: authenticate a request, then answer it.  A server which performs
 * file operations before the reply must call stftp_server_prepare() first;
 * this validates the peer key and prepares msg2 without a second DH. */
const struct stftp_key *
stftp_server_request(struct stftp_hs *, const struct stftp_keytab *,
                     uint16_t opcode, const char *value,
                     uint8_t *p1, size_t *p1len);
int stftp_server_prepare(struct stftp_hs *);
int stftp_server_reply(struct stftp_hs *, const uint8_t *p2, size_t p2len,
                       char *value, struct stftp_session *);

/*
 * Record layer. Packets are in wire form (network byte order). A session
 * must be zeroed before its first use. stftp_seal() encrypts a nonce once
 * only; retransmissions go through stftp_send(), which keeps the records.
 * Input and output may be disjoint or the same buffer; partial overlap is
 * rejected before a nonce is consumed.
 */
int stftp_seal(struct stftp_session *, const void *, int, void *, int);
/* Open a record once.  Successfully decrypted DATA/ACK nonces are tracked
 * in a 64-entry receive window; repeats and records older than that window
 * are rejected as new records.  For an identical authenticated retransmission
 * stftp_open() returns -1 and sets rx_replay, leaving the plaintext in out;
 * a different record using a used nonce is rejected too.  The fixed ERROR
 * nonce can be opened only once.  Input and output may be disjoint or the
 * same buffer; partial overlap is rejected without authentication. */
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
 * to out; returns its length, or -1 to drop it.  Identical authenticated
 * DATA/ACK retransmissions are returned as well: the TFTP engine must see
 * them to acknowledge duplicates and recover out-of-order transfers.  They
 * are not marked as new nonces, and different records with a used nonce are
 * still dropped.  Destinations shorter than the four-byte TFTP header are
 * rejected before authentication.  A larger but still truncated DATA record
 * is authenticated, consumes its nonce, and is reported at its original
 * length so the transfer engine can reject it; an identical retransmission
 * remains deliverable.  ACK records must be exactly four plaintext bytes;
 * an ERROR may be truncated for its bounded display formatter.
 */
int stftp_deliver(struct stftp_session *, int len, void *out, int outsize);
void stftp_wipe(void *, size_t);

#endif
