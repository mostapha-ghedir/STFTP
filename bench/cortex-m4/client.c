/* a whole secure read as a boot loader would drive the library */
#include "stftp.h"
#include <string.h>
int stftp_random(void *b, size_t n){volatile uint8_t *rng=(void*)0x40000000; uint8_t*p=b; while(n--)*p++=*rng; return 0;}
extern volatile uint8_t net[2048]; volatile uint8_t net[2048]; volatile int netlen;
static struct stftp_hs hs; static struct stftp_session s;
void _start(void){
  uint8_t kid[8]={1}, psk[32]={2}, p1[64]="boot.img\0octet", p2[STFTP_P2_PAD], out[516], pkt[4]={0,4,0,0};
  char value[STFTP_MAX_VALUE]; size_t p2len; int n;
  stftp_client_request(&hs,kid,psk,1,p1,15,value);
  memcpy((void*)net,value,strlen(value));
  stftp_client_finish(&hs,(char*)net,p2,&p2len,&s);
  stftp_reserve(&s,512);
  const uint8_t *r=stftp_sealed_record(&s,pkt,4,&n); if(r) memcpy((void*)net,r,n);
  for(;;){ memcpy(s.rx,(void*)net,netlen); n=stftp_deliver(&s,netlen,out,sizeof out); if(n<0)break; }
  stftp_end(&s); for(;;);
}
