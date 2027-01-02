int strncmp(const char*a,const char*b,size_t n){for(;n--;a++,b++){if(*a!=*b||!*a)return (unsigned char)*a-(unsigned char)*b;}return 0;}
char *strncpy(char*d,const char*s,size_t n){char*r=d;while(n&&*s){*d++=*s++;n--;}while(n--)*d++=0;return r;}
char *strstr(const char*h,const char*n){size_t l=strlen(n);for(;*h;h++)if(!strncmp(h,n,l))return(char*)h;return 0;}
int strcmp(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return (unsigned char)*a-(unsigned char)*b;}
void *realloc(void *p,size_t n){void*q=malloc(n);if(q&&p)memcpy(q,p,n);return q;}
