#!/bin/sh
# Static size and stack of a secure TFTP read built for Cortex-M4 (nothing is run).
# Needs clang, ld.lld, llvm-size, llvm-objdump and python3.  usage: build.sh [-Os|-Oz]
cd "$(dirname "$0")" || exit 1
R=../../common; mkdir -p o; rm -f o/*
F="--target=thumbv7em-none-eabi -mcpu=cortex-m4 -mthumb -ffreestanding -ffunction-sections -fdata-sections -DSTFTP_EMBEDDED -Iinc -I$R -I$R/crypto -fstack-usage"
for f in $R/stftp.c $R/stftp-noise.c $R/crypto/monocypher.c $R/crypto/blake2s-ref.c rt.c client.c stubs.c; do
    clang $F ${1:--Os} -c $f -o o/$(basename $f .c).o || exit 1
done
ld.lld --gc-sections -e _start -Map=o/map o/*.o -o o/client.elf || exit 1
python3 size.py | grep LIBRARY
python3 stack.py
