#!/bin/sh
# usage: ./build.sh /path/to/STFTP
S="$1/common"; touch config.h
F="-mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -I. -I$S -I$S/.."
C="rec.c $S/stftp-noise.c $S/crypto/monocypher.c $S/crypto/blake2s-ref.c"
arm-none-eabi-gcc $F --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections main.c $C -o full.elf
arm-none-eabi-gcc $F --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -DBASE main.c -o base.elf
arm-none-eabi-size base.elf full.elf
arm-none-eabi-gcc $F -nostartfiles --specs=nano.specs -T m.ld -Wl,--gc-sections emu.c $C -o emu.elf
qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel emu.elf
