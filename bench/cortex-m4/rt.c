#include <stddef.h>
#include <stdint.h>
void *memcpy(void *d, const void *s, size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memmove(void *d, const void *s, size_t n){unsigned char*a=d;const unsigned char*b=s;if(a<b)while(n--)*a++=*b++;else while(n--)a[n]=b[n];return d;}
void *memset(void *d,int c,size_t n){unsigned char*a=d;while(n--)*a++=c;return d;}
int memcmp(const void *x,const void *y,size_t n){const unsigned char*a=x,*b=y;for(;n--;a++,b++)if(*a!=*b)return *a-*b;return 0;}
size_t strlen(const char *s){size_t n=0;while(s[n])n++;return n;}
/* static arena: the measurement does not include an allocator */
static unsigned char arena[8192]; static size_t used;
void *malloc(size_t n){size_t a=(n+7)&~7u;if(used+a>sizeof arena)return 0;void*p=arena+used;used+=a;return p;}
void *calloc(size_t n,size_t m){void*p=malloc(n*m);if(p)memset(p,0,n*m);return p;}
void free(void *p){(void)p;}
char *strchr(const char *s,int c){for(;;s++){if(*s==(char)c)return(char*)s;if(!*s)return 0;}}
int errno;
void *memchr(const void *s,int c,size_t n){const unsigned char*a=s;for(;n--;a++)if(*a==(unsigned char)c)return(void*)a;return 0;}
void __aeabi_memcpy(void*d,const void*s,size_t n){memcpy(d,s,n);} void __aeabi_memcpy4(void*d,const void*s,size_t n){memcpy(d,s,n);} void __aeabi_memcpy8(void*d,const void*s,size_t n){memcpy(d,s,n);}
void __aeabi_memclr(void*d,size_t n){memset(d,0,n);} void __aeabi_memclr4(void*d,size_t n){memset(d,0,n);} void __aeabi_memclr8(void*d,size_t n){memset(d,0,n);}
void __aeabi_memset(void*d,size_t n,int c){memset(d,c,n);} void __aeabi_memset4(void*d,size_t n,int c){memset(d,c,n);}
void __aeabi_memmove(void*d,const void*s,size_t n){memmove(d,s,n);} void __aeabi_memmove4(void*d,const void*s,size_t n){memmove(d,s,n);}
