#include <stdio.h>
#include <string.h>
#include <time.h>
#include "stftp.h"
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
int main(void){static uint8_t pk[9000],w[9000];
 for(int L=512;L<=8192;L=L==512?1428:L==1428?8192:99999){struct stftp_session ss={0};memset(ss.ktx,7,32);ss.active=1;
  int N=60000;pk[0]=0;pk[1]=3;double t=now();for(int i=1;i<=N;i++){pk[2]=i>>8;pk[3]=i;if(stftp_seal(&ss,pk,L+4,w,sizeof w)<0)return 1;}
  double d=(now()-t)/N;printf("seal %d: %.2f us %.0f MB/s\n",L,d,L/d);}
 return 0;}
