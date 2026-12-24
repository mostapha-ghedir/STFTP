TEST = test-vectors

CFLAGS = -fsanitize=address,undefined -g -O1 -Wall -Wextra -I../../common -I../.. -I../../config
LDFLAGS = -fsanitize=address,undefined

SRCS = test-vectors.c ../../common/stftp.c ../../common/stftp-noise.c ../../common/crypto/monocypher.c ../../common/crypto/blake2s-ref.c

all: $(TEST)

$(TEST): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TEST)

.PHONY: all clean