# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright (c) 2006 H. Peter Anvin
# Copyright (c) 2024-2026 Intel Corporation; Author: H. Peter Anvin

SRCROOT = ..
VERSION = $(shell cat ../version)

-include ../config/MCONFIG
include ../MRULES

OBJS = tftpsubs.$(O) tftp-xfer.$(O) tftp-io.$(O) signal.$(O) \
	xalloc.$(O) xasprintf.$(O) progname.$(O) pollset.$(O) \
	clock.$(O) address.$(O) random.$(O) error.$(O) parsenum.$(O)
LIB  = libcommon.a

ifeq ($(STFTP),yes)
OBJS += stftp.$(O) stftp-noise.$(O) monocypher.$(O) blake2s-ref.$(O)
stftp.$(O) stftp-noise.$(O): stftp.h stftp-noise.h
endif

all: $(LIB)

$(LIB): $(OBJS)
	-rm -f $(LIB)
	$(AR) $(LIB) $(OBJS)
	$(RANLIB) $(LIB)

$(OBJS): tftpsubs.h
tftp-xfer.$(O): tftp-xfer.h
tftp-io.$(O): tftp-io.h tftp-xfer.h
monocypher.$(O): crypto/monocypher.c
	$(CC) $(CFLAGS) -c crypto/monocypher.c -o $@
blake2s-ref.$(O): crypto/blake2s-ref.c
	$(CC) $(CFLAGS) -c crypto/blake2s-ref.c -o $@

install:

clean:
	rm -f $(LIB)

# Used once per transfer: size matters more than speed here
stftp.$(O) stftp-noise.$(O) blake2s-ref.$(O): CFLAGS += -Os
