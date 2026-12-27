#!/bin/sh
# usage: ./build.sh /path/to/STFTP
# Builds the size benchmark from the real common/stftp.c (-DSTFTP_EMBEDDED). Needs arm-none-eabi-gcc and qemu.
# NOT run in the phase 0/1 work (no ARM toolchain there): every figure from the old rec.c copy is obsolete.
S="$1/common"; touch config.h
F="-mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -DSTFTP_EMBEDDED -I. -I$S -I$S/.."
C="$S/stftp.c stubs.c $S/stftp-noise.c $S/crypto/monocypher.c $S/crypto/blake2s-ref.c"
arm-none-eabi-gcc $F --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections main.c $C -o full.elf
arm-none-eabi-gcc $F --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -DBASE main.c -o base.elf
arm-none-eabi-size base.elf full.elf
arm-none-eabi-gcc $F -nostartfiles --specs=nano.specs -T m.ld -Wl,--gc-sections emu.c $C -o emu.elf
qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel emu.elf
