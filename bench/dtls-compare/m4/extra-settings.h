/* Cortex-M4 client-only, size-oriented */
extern int cmp_seed(unsigned char *out, unsigned int len);
#define CUSTOM_RAND_GENERATE_SEED cmp_seed
#define NO_WOLFSSL_SERVER
#undef WOLFSSL_SEND_HRR_COOKIE
#define CURVE25519_SMALL
#define SIZEOF_LONG 4
#define SIZEOF_LONG_LONG 8
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define USER_TICKS
#define NO_ASN_TIME
#define TIME_OVERRIDES
#define HAVE_TIME_T_TYPE
typedef long time_t;
#define XTIME(t) cmp_time(t)
#define XSTRNCASECMP(a,b,n) strncmp(a,b,n)
