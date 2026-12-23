# USAGE

UNTESTED - do not use in production.

## Build

```
./autogen.sh
./configure
make
```

Disable S-TFTP:
```
./configure --disable-stftp
make
```

## Key generation

Server key file (one line per device):
```
<kid 16 hex> <psk 64 hex> <rights> <directory> <max_size>
```
Client key file (one line):
```
<kid 16 hex> <psk 64 hex>
```

Key files must not be group- or world-readable.

## Server

```
tftpd --key-file /path/to/server.keys ...
```

## Client

```
tftp --key-file /path/to/client.key server file
```

Client rejects `--no-options` with `--key-file`.