#pragma once
#include "r4_wire.h"
#include <sys/socket.h>
#include <errno.h>

/* The ticket's final four words are reserved and zero on the outbound
 * channel. Keep the exact wire image, but do not release those bytes until
 * the host has COMPLETED the credential payload and stamped that fact.
 * A receiver cannot finish reading the 256-byte frame before this barrier.
 * A send() return by itself has no ordering against a concurrent reader. */
enum { R4_PAYLOAD=R4_CONSUMED * sizeof(r4_word), R4_FRAGMENT=sizeof(r4_message)-R4_PAYLOAD };
_Static_assert(R4_PAYLOAD==224 && R4_FRAGMENT==32,"fixed R4 framing");
typedef struct {
    unsigned sent;
    r4_word payload_done,release_start,release_end;
} r4_transfer;

/* 1 complete, 0 needs a later wake, -1 failure. One host, no blocking,
 * no retry loop. The caller still owns the frame on a short write. */
static inline int r4_send_ticket(int fd,const r4_message *frame,r4_transfer *v) {
    if(fd<0 || frame->a[R4_VER]!=R4_VERSION || frame->a[R4_KIND]!=R4_TICKET ||
       v->sent>=sizeof *frame || (v->sent>=R4_PAYLOAD)!=(v->payload_done>0))return -1;
    for(unsigned i=R4_CONSUMED;i<R4_LENGTH;i++)if(frame->a[i])return -1;
    for(int part=0;part<2;part++){
        bool payload=v->sent<R4_PAYLOAD;
        size_t limit=payload?R4_PAYLOAD:sizeof *frame;
        if(!payload && v->sent==R4_PAYLOAD)v->release_start=ptm_now();
        ssize_t n=send(fd,(const char*)frame+v->sent,limit-v->sent,MSG_DONTWAIT);
        if(n<0 && (errno==EAGAIN||errno==EINTR))return 0;
        if(n<=0 || (size_t)n>limit-v->sent)return -1;
        v->sent+=(unsigned)n;
        if(v->sent!=limit)return 0;
        if(payload) {
            v->payload_done=ptm_now();
            if(v->payload_done<frame->a[R4_ISSUED])return -1;
        }else{
            v->release_end=ptm_now();
            if(v->release_start<v->payload_done || v->release_end<v->release_start)return -1;
            return 1;
        }
    }
    return -1;
}
static inline bool r4_released(const r4_transfer *v,r4_word observed,r4_word consumed,r4_word received) {
    return v->sent==sizeof(r4_message) && observed>0 && observed==v->payload_done &&
        v->payload_done<=v->release_start && v->release_start<consumed &&
        v->release_start<=v->release_end && v->release_end<received && consumed<received;
}
