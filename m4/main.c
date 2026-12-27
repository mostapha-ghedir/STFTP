/* Size benchmark: Noise handshake and record layer from the real sources (common/). */
#include <stdint.h>
#include <stddef.h>
#include "stftp.h"
volatile uint8_t IN[600],OUT[600];
#ifndef BASE
int main(void){struct stftp_hs h; struct stftp_session s={0}; size_t n; uint8_t*i=(uint8_t*)IN,*o=(uint8_t*)OUT;
 stftp_hs_init(&h,1,i,i,22); stftp_hs_write(&h,i,i,32,o); if(stftp_hs_read(&h,i,64,o,&n))return 1; stftp_hs_split(&h,s.ktx,s.krx); s.active=true;
 return stftp_seal(&s,i,516,o,600)+stftp_open(&s,i,532,o,600);}
#else
int main(void){return IN[0]+OUT[0];}
#endif
