/* Exercise the actual receipt ring, exit source and direct wait. Only the
 * ledger callback is held. The short-lived target is this file's own image. */
#if !defined(PG_TEST) || !defined(PTM_R4) || defined(PTM_FIELD_ONLY)
#error "restricted to synthetic offline processes"
#endif
#include "recorder.h"
#include <poll.h>
#include <spawn.h>
#include <mach-o/dyld.h>
#include <sys/resource.h>
#include "r4_drain.inc"

static ptm33_bus bus;
ptm33_bus *ptm_formal_bus=&bus;
static atomic_uint entered,released,write_count;
static atomic_llong stored;
static long long event_seen;

_Noreturn void ptm_die(const char *name) {
    fprintf(stderr,"waiter control failed: %s\n",name);
    exit(87);
}
i64 ptm_now(void){return ptm_meter_now();}
const char *ptm_text(const char *query,...) {return query;}
void ptm_formal_poll(int id,i64 stamp){CHECK(id==3 && stamp>0);}
void ptm_event(int attempt,const char *kind,const char *detail) {
    CHECK(attempt==3);
    if (!strcmp(kind,"exit-observation"))return;
    if (!atomic_load(&write_count)) {
        CHECK(!strcmp(kind,"terminal-read"));
        event_seen=atoll(detail);
        r1_wake(&entered,0);
        long long deadline=ptm_now()+5*PTM_SECOND;
        while(!atomic_load(&released)) {
            int err=r1_wait_until(&released,0,deadline,0);
            CHECK(err!=ETIMEDOUT);
        }
        atomic_store(&stored,ptm_now());
    }
    atomic_fetch_add(&write_count,1);
}

static void once(const char *self,int full,int child) {
    atomic_store(&entered,0);atomic_store(&released,0);atomic_store(&write_count,0);
    atomic_store(&stored,0);
    ptm33_host active={.initialized=1,.id=3,.bus=&bus};
    atomic_store(&bus.active,3);
    atomic_store(&bus.notices[3].at[M33_INTEGRITY],0);
    CHECK(!pthread_mutex_init(&active.lock,NULL));
    r4_start_recorder(&active,3,"unused");
    CHECK(records.active && !records.start_error);
    i64 receipt=ptm_now();
    r4_mark_note(3,"terminal-read",receipt);
    long long cap=ptm_now()+3*PTM_SECOND;
    while(!atomic_load(&entered))CHECK(r1_wait_until(&entered,0,cap,0)!=ETIMEDOUT);
    CHECK(event_seen==receipt && !atomic_load(&stored));
    if (full) {
        for(int i=0;i<R4_NOTES;i++)r4_event(3,"gap","bounded");
        CHECK(records.overflow==1 && records.peak==R4_NOTES &&
              atomic_load(&bus.notices[3].at[M33_INTEGRITY])>0);
    }
    if (child) {
        int wire[2][2];
        for(int i=0;i<2;i++)CHECK(!pipe(wire[i]));
        posix_spawn_file_actions_t actions;
        posix_spawnattr_t attr;
        CHECK(!posix_spawn_file_actions_init(&actions));
        CHECK(!posix_spawnattr_init(&attr));
        CHECK(!posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT));
        for(int i=0;i<2;i++)CHECK(!posix_spawn_file_actions_adddup2(&actions,wire[i][1],i+1));
        char *args[]={(char*)self,"--own-child",NULL};
        char *env[]={"PATH=/usr/bin:/bin","PTM_OFFLINE_ONLY=1",NULL};
        pid_t child_pid=0;
        CHECK(!posix_spawn(&child_pid,self,&actions,&attr,args,env) && child_pid>1);
        posix_spawn_file_actions_destroy(&actions);
        posix_spawnattr_destroy(&attr);
        struct pollfd fds[2];
        for(int j=0;j<2;j++){
            close(wire[j][1]);
            fds[j]=(struct pollfd){.fd=wire[j][0],.events=POLLIN};
        }
        r4_exit_source source={.fd=-1};
        r4_source_open(&source,child_pid,fds);
        int status=0;
        struct rusage ru={0};
        int exited=0;
        while(!exited) {
            int n=r4_wait_events(&source,fds,false,true);
            CHECK(n>=0 || errno==EINTR);
            for(int j=0;j<2;j++)if(fds[j].revents) {
                char data[512];
                if(read(fds[j].fd,data,sizeof data)==0){
                    close(fds[j].fd);
                    fds[j].fd=-1;
                }
            }
            int rc=ptm33_wait4(&active,child_pid,&status,&ru);
            if(rc==child_pid)exited=1;
            else CHECK(rc==0 || errno==EINTR);
        }
        CHECK(WIFEXITED(status) && !WEXITSTATUS(status) && atomic_load(&active.done) &&
              active.waiter_end>=active.waiter_start && !atomic_load(&stored));
        r4_source_end(&source,0);
        for(int j=0;j<2;j++)if(fds[j].fd>=0)close(fds[j].fd);
        r4_exit_record(3,&source);
    }
    r1_wake(&released,0);
    CHECK(r4_join_recorder()==!full);
    CHECK(atomic_load(&write_count)==(full?R4_NOTES:1));
    CHECK(atomic_load(&stored)>receipt && (!child || atomic_load(&stored)>active.waiter_end));
    CHECK(!pthread_mutex_destroy(&active.lock));
}
int main(int argc,char **argv) {
    CHECK(getenv("PTM_OFFLINE_ONLY") && !strcmp(getenv("PTM_OFFLINE_ONLY"),"1"));
    if(argc==2 && !strcmp(argv[1],"--own-child"))return 0;
    CHECK(argc==1);
    char self[PATH_MAX];uint32_t len=sizeof self;
    CHECK(!_NSGetExecutablePath(self,&len));
    for(int i=0;i<36;i++)once(self,i%6==0,i<4);
    puts("END11 END14 COST04 36 recorder lifetimes, 6 overflows, 4 direct waits during blocked persistence");
    return 0;
}
