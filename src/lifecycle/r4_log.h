
#pragma once
/* A narrow, bounded fast path for ordinary WindowServer records. Any
 * extension, duplicate key, non-ASCII text, escaped form, nested value,
 * control marker, loss, fault or uncertainty goes through the full decoder.
 * No field, including the text, is retained across a call. */
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>
typedef struct { const char *p;size_t n; } r4_token;
typedef struct { const char *p,*end; } r4_json;
static inline void r4_space(r4_json *j) {
    while(j->p<j->end && (*j->p==' '||*j->p=='\t'||*j->p=='\n'||*j->p=='\r'))j->p++;
}
static inline bool r4_take(r4_json *j,char c) {
    r4_space(j);
    if(j->p==j->end || *j->p!=c)return false;
    j->p++;
    return true;
}
static inline bool r4_string(r4_json *j,r4_token *out) {
    if(!r4_take(j,'"'))return false;
    out->p=j->p;
    while(j->p<j->end) {
        unsigned char c=*j->p++;
        if(c=='"'){out->n=(size_t)(j->p-out->p-1);return true;}
        if(c<32 || c>=127 || c=='\\')return false;
    }
    return false;
}
static inline bool r4_is(r4_token t,const char *literal) {
    return t.n==strlen(literal) && !memcmp(t.p,literal,t.n);
}
static inline bool r4_uint(r4_json *j,uint64_t *value) {
    r4_space(j);
    if(j->p==j->end || *j->p<'0'||*j->p>'9')return false;
    const char *first=j->p;
    uint64_t v=0;
    do {
        unsigned d=*j->p++-'0';
        if(v>(INT64_MAX-d)/10u)return false;
        v=v*10+d;
    }while(j->p<j->end&&*j->p>='0'&&*j->p<='9');
    *value=v;
    return j->p-first==1 || *first!='0';
}
static inline bool r4_ordinary(const char *line,size_t n,int sender,int server,char stamp[80]) {
    if(!line || !n || n>16384 || server<=1 || sender==server)return false;
    r4_json j={line,line+n};
    if(!r4_take(&j,'{'))return false;
    r4_token keys[40];
    unsigned mask=0;
    stamp[0]=0;
    for(unsigned k=0;k<40;k++) {
        r4_token key,word;
        if(!r4_string(&j,&key) || !key.n || key.n>64 || !r4_take(&j,':'))return false;
        for(unsigned i=0;i<k;i++)
            if(keys[i].n==key.n && !memcmp(keys[i].p,key.p,key.n))return false;
        keys[k]=key;
        r4_space(&j);
        if(j.p==j.end || r4_is(key,"finished") || r4_is(key,"count"))return false;
        if(r4_is(key,"processID")||r4_is(key,"processIdentifier")) {
            uint64_t v;
            if(!r4_uint(&j,&v)||v!=(unsigned)server)return false;
            mask|=1;
        } else if(r4_is(key,"messageType")) {
            if(!r4_string(&j,&word)||(!r4_is(word,"info")&&!r4_is(word,"default")&&
                                     !r4_is(word,"debug")))return false;
            mask|=2;
        } else if(r4_is(key,"eventType")) {
            if(!r4_string(&j,&word)||!r4_is(word,"logEvent"))return false;
            mask|=4;
        } else if(r4_is(key,"timestamp")) {
            if(!r4_string(&j,&word) || word.n>=80)return false;
            memcpy(stamp,word.p,word.n);stamp[word.n]='\0';
        } else if(*j.p=='"') {
            if(!r4_string(&j,&word))return false;
        } else {
            uint64_t scalar;
            if(!r4_uint(&j,&scalar))return false;
        }
        if(r4_take(&j,'}')) {
            r4_space(&j);return j.p==j.end && mask==7;
        }
        if(!r4_take(&j,','))return false;
    }
    return false;
}
