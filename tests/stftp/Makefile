TEST = test-vectors test-record

CFLAGS = -fsanitize=address,undefined -g -O1 -Wall -Wextra -I../../common -I../.. -I../../config -DSTFTP_TEST
LDFLAGS = -fsanitize=address,undefined

SRCS = ../../common/stftp.c ../../common/stftp-noise.c ../../common/crypto/monocypher.c ../../common/crypto/blake2s-ref.c

all: $(TEST)

$(TEST): %: %.c $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TEST)

.PHONY: all clean