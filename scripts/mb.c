#include <stdio.h>
#include <string.h>
#include <time.h>
#include "stftp.h"
#include "crypto/monocypher.h"
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
int main(void){struct stftp_key k={0};for(int i=0;i<32;i++)k.psk[i]=i;struct stftp_keytab tab={&k,1};
 struct stftp_hs c,s;char v[640];uint8_t p1[400];size_t n;
 stftp_client_request(&c,k.kid,k.psk,1,(const uint8_t*)"boot.img\0octet",15,v);
 int N=100000;double t=now();for(int i=0;i<N;i++)if(!stftp_server_request(&s,&tab,1,v,p1,&n))return 1;printf("accept-check %.2f us\n",(now()-t)/N);
 v[90]=v[90]=='A'?'B':'A';t=now();for(int i=0;i<N;i++)if(stftp_server_request(&s,&tab,1,v,p1,&n))return 2;printf("forged-reject %.2f us\n",(now()-t)/N);
 uint8_t a[32]={1},b[32]={9},o[32];t=now();for(int i=0;i<3000;i++){crypto_x25519(o,a,b);a[0]^=o[0];}printf("x25519 %.1f us\n",(now()-t)/3000);
 return 0;}
