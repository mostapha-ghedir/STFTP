#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "stftp-noise.h"
struct stftp_session{uint8_t ktx[32],krx[32];uint64_t tx_hi,rx_hi;int active;};
int stftp_seal(struct stftp_session*,const void*,int,void*,int);
int stftp_open(struct stftp_session*,const void*,int,void*,int);
extern uint32_t _ebss,_estack,_sdata,_edata,_sidata,_sbss;
static void sh(int op,const void*a){register int r0 __asm__("r0")=op;register const void*r1 __asm__("r1")=a;__asm__ volatile("bkpt 0xab":"+r"(r0):"r"(r1):"memory");}
static void put(const char*s){sh(4,s);}
static void num(uint32_t v){char b[12];int i=11;b[i]=0;do{b[--i]='0'+v%10;v/=10;}while(v);put(b+i);put("\n");}
static uint8_t psk[32],ec[32],es[32],m1[128],m2[128],pl[64],pk[600],out[600],data[516];
__attribute__((noinline)) static uint32_t paint(void){uint32_t sp;__asm__("mov %0, sp":"=r"(sp));for(uint32_t*p=&_ebss;p<(uint32_t*)(sp-32);p++)*p=0xA5A5A5A5;return sp;}
static uint32_t used(uint32_t top){uint32_t*p=&_ebss;while(*p==0xA5A5A5A5)p++;return top-(uint32_t)p;}
__attribute__((noinline)) static int client_side(void){
 struct stftp_hs c; struct stftp_session s={0}; size_t n; uint8_t pr[22]="NoiseTFTP/1";
 stftp_hs_init(&c,1,psk,pr,19); stftp_hs_write(&c,ec,(const uint8_t*)"boot.img\0octet",15,m1);
 struct stftp_hs sv; stftp_hs_init(&sv,0,psk,pr,19); if(stftp_hs_read(&sv,m1,63,pl,&n))return 1; stftp_hs_write(&sv,es,(const uint8_t*)"",0,m2);
 if(stftp_hs_read(&c,m2,48,pl,&n))return 2; stftp_hs_split(&c,s.ktx,s.krx); memcpy(s.krx,s.ktx,32); s.active=1;
 data[1]=3; data[3]=1; if(stftp_seal(&s,data,516,pk,600)!=532)return 3; if(stftp_open(&s,pk,532,out,600)!=516)return 4;
 pk[100]^=1; if(stftp_open(&s,pk,532,out,600)!=-1)return 5; return 0;}
int main(void){ for(int i=0;i<32;i++){psk[i]=i;ec[i]=i+40;es[i]=i+90;}
 uint32_t top=paint(); int r=client_side(); uint32_t u=used(top);
 put(r?"FAIL\n":"HANDSHAKE+RECORD OK\n"); put("peak stack bytes: "); num(u); put("sizeof hs: "); num(sizeof(struct stftp_hs)); 
 put("msg1[0..3]: "); num(((uint32_t)m1[0]<<24)|(m1[1]<<16)|(m1[2]<<8)|m1[3]); sh(0x18,(void*)0x20026); return 0;}
void Reset_Handler(void){uint32_t*s=&_sidata,*d=&_sdata;while(d<&_edata)*d++=*s++;for(d=&_sbss;d<&_ebss;)*d++=0;main();for(;;);}
__attribute__((section(".isr"),used)) static const void*vec[]={&_estack,Reset_Handler};
