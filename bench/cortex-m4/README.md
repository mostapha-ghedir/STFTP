# Cortex-M4 footprint

`sh build.sh` links the client side of the library (handshake and record layer)
for Cortex-M4 and prints the code size and the deepest stack path.

This is a static measurement. Nothing is executed, so it gives no timing and no
energy figures, and it is not a port: there is no TFTP client, network stack,
allocator or random generator. `rt.c` and `stubs.c` only let the link succeed;
they and the compiler's 64-bit helpers are not counted.
