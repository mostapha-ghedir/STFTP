/* Minimal DTLS 1.3: external PSK + X25519, TLS13-CHACHA20-POLY1305-SHA256, no certificates. Portable C only. */
#define WOLFSSL_TLS13
#define WOLFSSL_DTLS
#define WOLFSSL_DTLS13
#define WOLFSSL_NO_TLS12
#define NO_OLD_TLS
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_HKDF
#define HAVE_AEAD
#define HAVE_CURVE25519
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH
#define HAVE_HASHDRBG
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_SHA
#define NO_MD5
#define NO_RC4
#define NO_DES3
#define NO_PWDBASED
#define NO_CERTS
#define NO_ASN
#define NO_FILESYSTEM
#define NO_SESSION_CACHE
#define NO_RESUME_SUITE
#define SINGLE_THREADED
#define WOLFSSL_USER_IO
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_WOLFSSL_STUB
#define WC_NO_ASYNC_THREADING
#define SMALL_SESSION_CACHE
#define WOLFSSL_NO_SOCK
#define WOLFSSL_SEND_HRR_COOKIE
#define NO_AES
extern int cmp_seed(unsigned char *out, unsigned int len);
#define CUSTOM_RAND_GENERATE_SEED cmp_seed
#define NO_ERROR_STRINGS
#define WOLFSSL_MAX_MTU 1500
