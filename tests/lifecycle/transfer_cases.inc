/* A recipient can run before the sender's send() returns. The actual
 * transfer state machine must still produce an earlier causal mark. */
#include <sys/socket.h>
static struct {
    unsigned bytes,calls,chunk;
    int interrupted,hard_error,paused;
    long long clock,consumed;
    unsigned char data[sizeof(r4_message)];
} wire_test;
static long long ticket_time(void){return ++wire_test.clock;}
static ssize_t ticket_send(int fd,const void *data,size_t size,int flags) {
    CHECK4(fd==100 && flags==MSG_DONTWAIT && size>0);
    ++wire_test.calls;
    if(wire_test.hard_error){errno=EPIPE;return -1;}
    if(wire_test.interrupted){wire_test.interrupted=0;errno=EINTR;return -1;}
    if(wire_test.paused && wire_test.bytes==224) {
        wire_test.paused=0;errno=EAGAIN;return -1;
    }
    size_t actual=wire_test.chunk && wire_test.chunk<size?wire_test.chunk:size;
    CHECK4(actual<=sizeof wire_test.data-wire_test.bytes);
    memcpy(wire_test.data+wire_test.bytes,data,actual);
    wire_test.bytes+=actual;
    if(wire_test.bytes==sizeof(r4_message)){
        wire_test.consumed=ticket_time();
        wire_test.clock+=30667;
    }
    return (ssize_t)actual;
}
#define ptm_now ticket_time
#define send ticket_send
#include "r4_transfer.h"
#undef send
#undef ptm_now

static void publication_checks(void) {
    section("GEO-publication");
    r4_message msg={.a={[R4_VER]=R4_VERSION,[R4_KIND]=R4_TICKET,[R4_SEQ]=18,
                          [R4_ISSUED]=T,[R4_UNTIL]=T+50*M}};
    for(unsigned i=0;i<3;i++){
        memset(&wire_test,0,sizeof wire_test);
        wire_test.clock=T;
        wire_test.interrupted=i==1;
        wire_test.paused=i==1;
        wire_test.chunk=i==2?7:0;
        r4_transfer v={0};
        int rc=0;
        for(unsigned j=0;j<100&&rc==0;j++){
            unsigned n=wire_test.calls;
            rc=r4_send_ticket(100,&msg,&v);
            CHECK4(wire_test.calls<=n+2 && v.sent==wire_test.bytes);
            if(!rc)CHECK4(!wire_test.consumed && v.sent<sizeof msg);
            if(i==1 && j==1)CHECK4(!rc && v.sent==224 && v.payload_done>T && !v.release_end);
        }
        CHECK4(rc==1 && v.sent==256 && !memcmp(wire_test.data,&msg,sizeof msg));
        long long got=wire_test.consumed,replied=ticket_time();
        CHECK4(got<v.release_end && v.release_end-got>30000);
        CHECK4(r4_released(&v,v.payload_done,got,replied));
        CHECK4(!r4_released(&v,v.payload_done-1,got,replied));
        CHECK4(!r4_released(&v,v.payload_done,v.release_start,replied));
        CHECK4(!r4_released(&v,v.payload_done,got,v.release_end));
        CHECK4(!r4_released(&v,v.release_end,got,replied));
        /* Same protocol and bytes, old whole-frame post-return proof fails. */
        CHECK4(v.release_end>=got && v.payload_done<got);
        CHECK4(r4_send_ticket(100,&msg,&v)==-1);
    }
    memset(&wire_test,0,sizeof wire_test);
    r4_transfer t={0};
    msg.a[R4_LOOP]=1;
    CHECK4(r4_send_ticket(100,&msg,&t)==-1 && !wire_test.calls);
    msg.a[R4_LOOP]=0;wire_test.hard_error=1;
    CHECK4(r4_send_ticket(100,&msg,&t)==-1 && !t.sent && !t.payload_done);
}
