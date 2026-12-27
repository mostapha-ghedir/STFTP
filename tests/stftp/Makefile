TEST = test-vectors test-record test-packets test-seq

CFLAGS = -fsanitize=address,undefined -g -O1 -Wall -Wextra -I../../common -I../.. -I../../config -DSTFTP_TEST
LDFLAGS = -fsanitize=address,undefined

SRCS = ../../common/stftp.c ../../common/stftp-noise.c ../../common/crypto/monocypher.c ../../common/crypto/blake2s-ref.c

all: $(TEST)

test-seq: test-seq.c $(SRCS)
	$(CC) -O2 -g -Wall -Wextra -I../../common -I../.. -I../../config -DSTFTP_TEST -o $@ test-seq.c $(filter-out ../../common/stftp.c,$(SRCS))

test-vectors test-record test-packets: %: %.c $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TEST)

.PHONY: all clean