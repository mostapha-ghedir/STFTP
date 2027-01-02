/* the same secure read with DTLS 1.3 (client only, external PSK + X25519) */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <string.h>
extern volatile uint8_t net[2048]; volatile uint8_t net[2048]; volatile int netlen;
int cmp_seed(unsigned char *o, unsigned int n){volatile uint8_t *rng=(void*)0x40000000; while(n--)*o++=*rng; return 0;}
static int io_send(WOLFSSL *s, char *b, int n, void *c){(void)s;(void)c; memcpy((void*)net,b,n); return n;}
static int io_recv(WOLFSSL *s, char *b, int n, void *c){(void)s;(void)c; int l=netlen<n?netlen:n; memcpy(b,(void*)net,l); return l;}
static unsigned int psk_cb(WOLFSSL *s,const char *h,char *id,unsigned int idmax,unsigned char *key,unsigned int kmax,const char **suite)
{(void)s;(void)h;(void)idmax;(void)kmax; memcpy(id,"client01",9); memset(key,2,32); *suite="TLS13-CHACHA20-POLY1305-SHA256"; return 32;}
void _start(void){
  uint8_t p1[64]="\0\1boot.img\0octet", out[516]; int n;
  wolfSSL_Init();
  WOLFSSL_CTX *ctx=wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
  wolfSSL_CTX_set_psk_client_tls13_callback(ctx,psk_cb); wolfSSL_CTX_SetIORecv(ctx,io_recv); wolfSSL_CTX_SetIOSend(ctx,io_send);
  WOLFSSL *ssl=wolfSSL_new(ctx); int g[]={WOLFSSL_ECC_X25519};
  wolfSSL_set_groups(ssl,g,1); wolfSSL_UseKeyShare(ssl,WOLFSSL_ECC_X25519);
  if(wolfSSL_connect(ssl)==WOLFSSL_SUCCESS){ wolfSSL_write(ssl,p1,18); while((n=wolfSSL_read(ssl,out,sizeof out))>0){ wolfSSL_write(ssl,out,4); } }
  wolfSSL_free(ssl); wolfSSL_CTX_free(ctx); for(;;);
}
