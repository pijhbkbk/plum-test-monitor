
/* The same direct parent is the sole reaper. Separate SQLite/watch checks
 * from its wait and pipe loop. A bounded SPSC ring records first observations.
 * No extra process, run loop on the desktop, or termination authority. */
#include <sys/event.h>
enum { R4_NOTES=64 };
typedef struct { char kind[24],value[196]; } r4_note;
typedef struct {
    ptm33_host *sentry;
    pthread_t thread;
    atomic_uint write_pos,read_pos,wake;
    atomic_int stop;
    int id,active,overflow,start_error,peak;
    unsigned checks,wake_data,wake_timeout;
    i64 max_check,max_note;
    char marker[PATH_MAX];
    r4_note slots[R4_NOTES];
} r4_recorder;
static r4_recorder records;

static void r4_event(int id,const char *kind,const char *detail) {
    r4_recorder *r=&records;
    if (!r->active) {ptm_event(id,kind,detail);return;}
    unsigned n=atomic_load(&r->write_pos),count=n-atomic_load(&r->read_pos);
    r4_note *note=&r->slots[n%R4_NOTES];
    if(id!=r->id || count>=R4_NOTES || strlcpy(note->kind,kind,sizeof note->kind)>=sizeof note->kind ||
       strlcpy(note->value,detail,sizeof note->value)>=sizeof note->value) {
        if (!r->overflow++)ptm33_mark(ptm_formal_bus,id,M33_INTEGRITY,ptm_now());
        return;
    }
    if ((int)count>=r->peak)r->peak=(int)count+1;
    atomic_store(&r->write_pos,n+1);
    r1_wake(&r->wake,0);
}
static void r4_mark_note(int id,const char *kind,i64 when) {
    char detail[32];
    snprintf(detail,sizeof detail,"%lld",when);
    r4_event(id,kind,detail);
}
static void *r4_recorder_main(void *input) {
    r4_recorder *r=input;
    i64 due=ptm_now();
    bool checked=false;
    for(;;) {
        unsigned word=atomic_load(&r->wake);
        int stop=atomic_load(&r->stop);
        unsigned read=atomic_load(&r->read_pos),end=atomic_load(&r->write_pos);
        while(read!=end) {
            const r4_note *n=&r->slots[read%R4_NOTES];
            i64 start=ptm_now();
            ptm_event(r->id,n->kind,n->value);
            i64 cost=ptm_now()-start;
            if(cost>r->max_note)r->max_note=cost;
            atomic_store(&r->read_pos,++read);
        }
        if (stop)break;
        i64 now=ptm_now();
        if(now>=due && !atomic_load(&r->sentry->done)) {
            ptm_formal_poll(r->id,now);
            i64 draw=atomic_load(&r->sentry->draw);
            if (draw && !checked && ptm_now()-draw>8*PTM_SECOND) {
                checked=!access(r->marker,F_OK);
                if (!checked) ptm33_mark(ptm_formal_bus,r->id,M33_WINDOW,draw+8*PTM_SECOND);
            }
            r->checks++;
            i64 elapsed=ptm_now()-now;
            if(elapsed>r->max_check)r->max_check=elapsed;
            due=now+15*PTM_MS;
        }
        if (atomic_load(&r->sentry->done))due=ptm_now()+15*PTM_MS;
        if(r1_wait_until(&r->wake,word,due,0)==ETIMEDOUT)r->wake_timeout++;
        else r->wake_data++;
    }
    return NULL;
}
static void r4_start_recorder(ptm33_host *s,int id,const char *marker) {
    r4_recorder *r=&records;
    memset(r,0,sizeof *r);
    r->sentry=s;r->id=id;
    if(!s->initialized || s->id!=id)return;
    strlcpy(r->marker,marker,sizeof r->marker);
    r->start_error=pthread_create(&r->thread,NULL,r4_recorder_main,r);
    r->active=!r->start_error;
}
static bool r4_join_recorder(void) {
    r4_recorder *r=&records;
    if(!r->active)return true;
    atomic_store(&r->stop,1);
    r1_wake(&r->wake,0);
    CHECK(!pthread_join(r->thread,NULL));
    r->active=0;
    return !r->overflow && atomic_load(&r->write_pos)==atomic_load(&r->read_pos);
}
typedef struct {
    int fd,error;
    unsigned observed,timeout,alerts,pipe_wakes,wait_calls;
    i64 exit_note,hup,lock_ns,last_lock,locked,returned,max_lock;
} r4_exit_source;
static void r4_source_end(r4_exit_source *e,int error) {
    if(e->fd>=0)close(e->fd);
    e->fd=-1;
    if(error)e->error=error;
}
static void r4_source_open(r4_exit_source *e,pid_t pid,const struct pollfd in[2]) {
    e->fd=kqueue();
    struct kevent c[3];
    EV_SET(&c[0],pid,EVFILT_PROC,EV_ADD|EV_ONESHOT,NOTE_EXIT,0,NULL);
    for(int i=0;i<2;i++)EV_SET(&c[i+1],in[i].fd,EVFILT_READ,EV_ADD|EV_ENABLE,0,0,NULL);
    if(e->fd<0 || fcntl(e->fd,F_SETFD,FD_CLOEXEC) || kevent(e->fd,c,3,NULL,0,NULL)<0)
        r4_source_end(e,errno);
}
static int r4_wait_events(r4_exit_source *e,struct pollfd in[2],bool recheck,bool joined) {
    in[0].revents=in[1].revents=0;
    if (e->fd<0)return poll(in,2,recheck?0:15);
    struct timespec timeout={.tv_nsec=recheck?0:joined?100000000:15000000};
    struct kevent out[3];
    int n=kevent(e->fd,NULL,0,out,3,&timeout);
    i64 at=ptm_now();
    if(n<0 && errno==EINTR)return -1;
    if(n<0) {r4_source_end(e,errno);return poll(in,2,0);}
    if (!n)e->timeout++;
    for(int i=0;i<n;i++) {
        if(out[i].flags&EV_ERROR) {
            r4_source_end(e,out[i].data?(int)out[i].data:EIO);
            return poll(in,2,0);
        }
        if(out[i].filter==EVFILT_PROC && (out[i].fflags&NOTE_EXIT)) {
            if(!e->exit_note)e->exit_note=at;
            ++e->alerts;
        } else if (out[i].filter==EVFILT_READ) {
            ++e->pipe_wakes;
            for(int j=0;j<2;j++)if((int)out[i].ident==in[j].fd) {
                in[j].revents=POLLIN;
                if (out[i].flags&EV_EOF) {
                    in[j].revents|=POLLHUP;
                    if(!e->hup)e->hup=at;
                }
            }
        }
    }
    e->observed++;
    return n;
}
static void r4_exit_record(int id,const r4_exit_source *e) {
    const r4_recorder *r=&records;
    ptm_event(id,"exit-observation",ptm_text(
        "select json_object('exit_note_ns',nullif(%lld,0),'pipe_end_ns',nullif(%lld,0),"
        "'acquire_ns',%lld,'wait_call_ns',%lld,'wait_return_ns',%lld,'max_lock_ns',%lld,"
        "'total_lock_ns',%lld,'wait_calls',%u,'wake_exit',%u,'wake_stream',%u,'timeouts',%u,"
        "'event_error',%d,'recorder_error',%d,'event_count',%u,'peak',%d,'overflow',%d,"
        "'observer_checks',%u,'observer_wakes',%u,'observer_timeouts',%u,'max_check_ns',%lld,"
        "'max_note_ns',%lld)",e->exit_note,e->hup,e->last_lock,e->locked,e->returned,e->max_lock,
        e->lock_ns,e->wait_calls,e->alerts,e->pipe_wakes,e->timeout,e->error,r->start_error,
        atomic_load(&r->write_pos),r->peak,r->overflow,r->checks,r->wake_data,r->wake_timeout,
        r->max_check,r->max_note));
}
