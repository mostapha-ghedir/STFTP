TEST = test-vectors test-record test-packets test-seq test-error

CFLAGS = -fsanitize=address,undefined -g -O1 -Wall -Wextra -I../../common -I../.. -I../../config -DSTFTP_TEST
# libcrypto, if ./configure --with-openssl asked for it
LDFLAGS = -fsanitize=address,undefined \
	$(shell sed -n 's/^LIBS *= *//p' ../../config/MCONFIG 2>/dev/null)

SRCS = ../../common/stftp.c ../../common/stftp-noise.c ../../common/crypto/monocypher.c ../../common/crypto/blake2s-ref.c

all: $(TEST)

test-seq: test-seq.c $(SRCS)
	$(CC) $(CFLAGS) -o $@ test-seq.c $(filter-out ../../common/stftp.c,$(SRCS)) $(LDFLAGS)

test-vectors test-record test-packets: %: %.c $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test-error: test-error.c ../../common/error.c ../../common/xasprintf.c \
		../../common/xalloc.c ../../common/progname.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TEST)

.PHONY: all clean