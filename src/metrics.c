#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "metrics.h"
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

enum { MAX_CPUS = 128, MAX_DISPLAYS = 16 };
enum { EXECUTOR, HOST, UI, TARGET, GUARDIAN, SAMPLER, WINDOW_SERVER, ROLE_COUNT };
static const char *const role_names[] = {"executor","host","ui","target","guardian","sampler","WindowServer"};
static const char *const labels[] = {"执行器","托管","菜单","目标","后台","采集","WindowServer"};
static volatile sig_atomic_t stopping;

static void stop_sampler(int signo) { (void)signo; stopping = 1; }
static uint64_t monotonic_ns(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW); }
static uint64_t awake_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }

uint64_t ptm_mach_ns(uint64_t ticks) {
    mach_timebase_info_data_t tb;
    if (mach_timebase_info(&tb) != KERN_SUCCESS || !tb.denom) return PTM_NO_READING;
    __uint128_t result = (__uint128_t)ticks * tb.numer / tb.denom;
    return result < UINT64_MAX ? (uint64_t)result : PTM_NO_READING;
}

bool ptm_metrics_interval(uint64_t t0, uint64_t t1, uint64_t awake0, uint64_t awake1) {
    if (!t0 || t1 <= t0 || awake1 <= awake0) return false;
    uint64_t elapsed = t1 - t0, active = awake1 - awake0;
    uint64_t drift = elapsed > active ? elapsed - active : active - elapsed;
    /* Do not bridge a missed full sampling period or a sleep/wake transition. */
    return elapsed < PTM_PERIOD_NS * 2 && drift < UINT64_C(10000000);
}

static uint64_t difference(uint64_t a, uint64_t b) {
    return b >= a && b != PTM_NO_READING ? b - a : PTM_NO_READING;
}

bool ptm_metrics_delta(const ptm_counters *a, const ptm_counters *b, ptm_difference *d) {
    *d = (ptm_difference){.read_bytes=PTM_NO_READING, .written_bytes=PTM_NO_READING,
                          .wakes=PTM_NO_READING, .cpu_percent=NAN};
    if (a->pid <= 0 || a->pid != b->pid || !a->birth_us || a->birth_us != b->birth_us ||
        a->raw_birth != b->raw_birth ||
        !ptm_metrics_interval(a->mono_ns,b->mono_ns,a->awake_ns,b->awake_ns)) return false;
    uint64_t user = difference(a->user_ns,b->user_ns);
    uint64_t sys = difference(a->system_ns,b->system_ns);
    if (user == PTM_NO_READING || sys == PTM_NO_READING) return false;
    d->elapsed_ns = b->mono_ns - a->mono_ns;
    d->user_ns = user;
    d->system_ns = sys;
    d->cpu_percent = (user + (double)sys) * 100.0 / d->elapsed_ns;
    d->read_bytes = difference(a->read_bytes,b->read_bytes);
    d->written_bytes = difference(a->written_bytes,b->written_bytes);
    d->wakes = difference(a->wakes,b->wakes);
    return true;
}

bool ptm_gpu_percent(int drivers, bool available, double value, double *out) {
    *out = NAN;
    if (drivers != 1 || !available || !isfinite(value) || value < 0 || value > 100) return false;
    *out = value;
    return true;
}

static bool cf_number(CFTypeRef value, CFNumberType type, void *out) {
    return value && CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberGetValue(value,type,out);
}

/* Read explicit logical IDs, never infer a topology from core counts. */
static void read_clusters(char types[MAX_CPUS]) {
    memset(types,'?',MAX_CPUS);
    io_registry_entry_t cpus = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/cpus");
    if (!cpus) return;
    io_iterator_t children;
    if (IORegistryEntryGetChildIterator(cpus,kIODeviceTreePlane,&children) == KERN_SUCCESS) {
        io_object_t entry;
        bool seen[MAX_CPUS] = {false};
        while ((entry = IOIteratorNext(children))) {
            CFTypeRef id = IORegistryEntryCreateCFProperty(entry,CFSTR("logical-cpu-id"),NULL,0);
            CFTypeRef type = IORegistryEntryCreateCFProperty(entry,CFSTR("cluster-type"),NULL,0);
            int n;
            if (cf_number(id,kCFNumberIntType,&n) && n >= 0 && n < MAX_CPUS) {
                char code = '?';
                if (type && CFGetTypeID(type)==CFDataGetTypeID() && CFDataGetLength(type)>0)
                    code = (char)*CFDataGetBytePtr(type);
                types[n] = !seen[n] && (code == 'P' || code == 'E') ? code : '?';
                seen[n] = true;
            }
            if (id) CFRelease(id);
            if (type) CFRelease(type);
            IOObjectRelease(entry);
        }
        IOObjectRelease(children);
    }
    IOObjectRelease(cpus);
}

static double gpu_load(void) {
    io_iterator_t drivers;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOAccelerator"),
                                     &drivers) != KERN_SUCCESS) return NAN;
    io_service_t driver;
    int found = 0;
    bool available = false;
    double percent = NAN, result;
    while ((driver = IOIteratorNext(drivers))) {
        ++found;
        CFTypeRef stats = IORegistryEntryCreateCFProperty(driver,CFSTR("PerformanceStatistics"),NULL,0);
        if (stats && CFGetTypeID(stats)==CFDictionaryGetTypeID()) {
            CFTypeRef value = CFDictionaryGetValue(stats,CFSTR("Device Utilization %"));
            available = cf_number(value,kCFNumberDoubleType,&percent);
        }
        if (stats) CFRelease(stats);
        IOObjectRelease(driver);
    }
    IOObjectRelease(drivers);
    ptm_gpu_percent(found,available,percent,&result);
    return result;
}

static const char *power_source(void) {
    CFTypeRef snapshot = IOPSCopyPowerSourcesInfo();
    if (!snapshot) return "NA";
    CFStringRef source = IOPSGetProvidingPowerSourceType(snapshot);
    const char *name = "NA";
    if (source && CFEqual(source,CFSTR(kIOPMACPowerKey))) name = "AC";
    if (source && CFEqual(source,CFSTR(kIOPMBatteryPowerKey))) name = "battery";
    if (source && CFEqual(source,CFSTR(kIOPMUPSPowerKey))) name = "UPS";
    CFRelease(snapshot);
    return name;
}

static void display_list(char *text, size_t capacity) {
    CGDirectDisplayID ids[MAX_DISPLAYS];
    uint32_t count = 0;
    strlcpy(text,"NA",capacity);
    if (CGGetActiveDisplayList(MAX_DISPLAYS,ids,&count) != kCGErrorSuccess || !count) return;
    text[0] = 0;
    for (unsigned i=0; i<count; ++i) {
        char item[128], rate[32]="NA";
        CGDisplayModeRef mode = CGDisplayCopyDisplayMode(ids[i]);
        if (mode) {
            double hz = CGDisplayModeGetRefreshRate(mode);
            if (hz > 0) snprintf(rate,sizeof rate,"%.3f",hz);
            snprintf(item,sizeof item,"%s%s:%zux%zupt/%zux%zupx@%sHz",
                     i ? "|" : "",CGDisplayIsBuiltin(ids[i]) ? "internal" : "external",
                     CGDisplayModeGetWidth(mode),CGDisplayModeGetHeight(mode),
                     CGDisplayModeGetPixelWidth(mode),CGDisplayModeGetPixelHeight(mode),rate);
            CGDisplayModeRelease(mode);
        } else strlcpy(item,i ? "|NA":"NA",sizeof item);
        strlcat(text,item,capacity);
    }
}

typedef struct {
    uint32_t ticks[MAX_CPUS][CPU_STATE_MAX], count;
    uint64_t swapouts, swap_used, free_bytes, ram_bytes;
    int pressure, thermal;
    pid_t front_pid;
    double gpu;
    const char *power;
    char displays[MAX_DISPLAYS*128];
} system_reading;

static bool sys_read(const char *key, void *out, size_t size) {
    size_t actual = size;
    return !sysctlbyname(key,out,&actual,NULL,0) && actual == size;
}

static void collect_system(system_reading *s) {
    *s = (system_reading){.swapouts=PTM_NO_READING,.swap_used=PTM_NO_READING,
                           .free_bytes=PTM_NO_READING,.ram_bytes=PTM_NO_READING,.pressure=-1};
    host_t host = mach_host_self();
    natural_t count = 0;
    processor_info_array_t info = NULL;
    mach_msg_type_number_t length = 0;
    if (host_processor_info(host,PROCESSOR_CPU_LOAD_INFO,&count,&info,&length)==KERN_SUCCESS) {
        if (count <= MAX_CPUS && length >= count * CPU_STATE_MAX) {
            s->count = count;
            memcpy(s->ticks,info,count * sizeof s->ticks[0]);
        }
        vm_deallocate(mach_task_self(),(vm_address_t)info,length*sizeof(*info));
    }
    vm_statistics64_data_t vm;
    mach_msg_type_number_t n = HOST_VM_INFO64_COUNT;
    if (host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&vm,&n)==KERN_SUCCESS &&
        n == HOST_VM_INFO64_COUNT) {
        s->swapouts = vm.swapouts;
        s->free_bytes = (uint64_t)vm.free_count * vm_page_size;
    }
    mach_port_deallocate(mach_task_self(),host);
    struct xsw_usage swap;
    if (sys_read("vm.swapusage",&swap,sizeof swap)) s->swap_used = swap.xsu_used;
    if (!sys_read("hw.memsize",&s->ram_bytes,sizeof s->ram_bytes)) s->ram_bytes = PTM_NO_READING;
    if (!sys_read("kern.memorystatus_vm_pressure_level",&s->pressure,sizeof s->pressure)) s->pressure = -1;
    s->power = power_source();
    s->gpu = gpu_load();
    display_list(s->displays,sizeof s->displays);
    ptm_environment(&s->front_pid,&s->thermal);
}

static double core_load(const uint32_t *before, const uint32_t *after) {
    uint64_t total = 0;
    for (unsigned i=0; i<CPU_STATE_MAX; ++i) {
        if (after[i] < before[i]) return NAN;
        total += after[i] - before[i];
    }
    uint32_t idle = after[CPU_STATE_IDLE] - before[CPU_STATE_IDLE];
    return total ? 100.0 * (total - idle) / total : NAN;
}

typedef struct {
    ptm_counters counters;
    uint64_t footprint, rss, expected_birth;
    int threads, fds;
    const char *status;
} process_sample;

/* Discover only the compositor PID. All other rows are discarded immediately.
   Revalidate the cached identity without doing a process-table walk per tick. */
static pid_t find_window_server(pid_t previous) {
    static uint64_t retry_ns;
    if (previous > 0) {
        int mib[4] = {CTL_KERN,KERN_PROC,KERN_PROC_PID,previous};
        struct kinfo_proc current;
        size_t size = sizeof current;
        if (!sysctl(mib,4,&current,&size,NULL,0) && size == sizeof current &&
            !strcmp(current.kp_proc.p_comm,"WindowServer")) return previous;
    }
    uint64_t now = monotonic_ns();
    if (now < retry_ns) return 0;
    retry_ns = now + UINT64_C(15000000000);
    int mib[4] = {CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};
    size_t size = 0;
    if (sysctl(mib,4,NULL,&size,NULL,0) || size > 8192*sizeof(struct kinfo_proc)) return 0;
    size += 32*sizeof(struct kinfo_proc);
    struct kinfo_proc *table = malloc(size);
    if (!table) return 0;
    pid_t found = 0;
    if (!sysctl(mib,4,table,&size,NULL,0)) {
        for (size_t i = 0; i < size/sizeof *table; ++i)
            if (!strcmp(table[i].kp_proc.p_comm,"WindowServer") && table[i].kp_eproc.e_ucred.cr_uid!=getuid()) {
                found = table[i].kp_proc.p_pid;
                break;
            }
    }
    free(table);
    return found;
}

static uint64_t lookup_birth(const struct proc_bsdinfo *info) {
    return info->pbi_start_tvsec * UINT64_C(1000000) + info->pbi_start_tvusec;
}

static const char *missing_process(int status) {
    return status==EPERM || status==EACCES ? "denied" : "denied_or_gone";
}

static void collect_process(process_sample *p) {
    ptm_counters *c = &p->counters;
    p->footprint = p->rss = PTM_NO_READING;
    c->user_ns = c->system_ns = c->read_bytes = c->written_bytes = c->wakes = PTM_NO_READING;
    p->threads = p->fds = -1;
    p->status = "no_pid";
    if (c->pid <= 0) return;
    struct proc_taskallinfo info;
    p->status = "denied_or_gone";
    errno = 0;
    if (proc_pidinfo(c->pid,PROC_PIDTASKALLINFO,0,&info,sizeof info) != sizeof info) {
        p->status = missing_process(errno);
        return;
    }
    p->status = "identity_changed";
    uint64_t birth = lookup_birth(&info.pbsd);
    if (!birth || (p->expected_birth && p->expected_birth != birth)) return;
    struct rusage_info_v4 ru;
    bool have_usage = !proc_pid_rusage(c->pid,RUSAGE_INFO_V4,(rusage_info_t*)&ru);
    c->mono_ns = monotonic_ns();
    c->awake_ns = awake_ns();
    struct proc_fdinfo fds[256];
    int bytes = proc_pidinfo(c->pid,PROC_PIDLISTFDS,0,fds,sizeof fds);
    struct proc_bsdinfo check;
    if (proc_pidinfo(c->pid,PROC_PIDTBSDINFO,0,&check,sizeof check) != sizeof check ||
        lookup_birth(&check) != birth) return;
    c->birth_us = birth;
    if (bytes>0 && (size_t)bytes<sizeof fds) p->fds = bytes / (int)sizeof fds[0];
    p->threads = info.ptinfo.pti_threadnum;
    if (!have_usage) {
        p->status = "task_only";
        c->user_ns = ptm_mach_ns(info.ptinfo.pti_total_user);
        c->system_ns = ptm_mach_ns(info.ptinfo.pti_total_system);
        p->rss = info.ptinfo.pti_resident_size;
        return;
    }
    p->status = "rusage";
    c->raw_birth = ru.ri_proc_start_abstime;
    c->user_ns = ptm_mach_ns(ru.ri_user_time);
    c->system_ns = ptm_mach_ns(ru.ri_system_time);
    c->read_bytes = ru.ri_diskio_bytesread;
    c->written_bytes = ru.ri_diskio_byteswritten;
    c->wakes = ru.ri_interrupt_wkups;
    p->footprint = ru.ri_phys_footprint;
    p->rss = ru.ri_resident_size;
}

/* All paths relative to the already selected private run directory. */
#ifdef PTM_METRIC_TEST
int ptm_metric_missing_test(void) {
    process_sample p={0};
    p.counters.pid=getpid();
    p.expected_birth=1;
    collect_process(&p);
    if (strcmp(p.status,"identity_changed") || p.rss!=PTM_NO_READING)
        return 1;
    p=(process_sample){0};
    p.counters.pid=INT_MAX;
    collect_process(&p);
    if (strcmp(p.status,"denied_or_gone") || p.rss!=PTM_NO_READING)
        return 2;
    p=(process_sample){0};
    collect_process(&p);
    if (strcmp(p.status,"no_pid") || p.rss!=PTM_NO_READING)
        return 3;
    if (strcmp(missing_process(EPERM),"denied") || strcmp(missing_process(EACCES),"denied") ||
        strcmp(missing_process(ESRCH),"denied_or_gone"))
        return 4;
    printf("I05 EPERM/EACCES denied, identity_changed, denied_or_gone and no_pid: RSS missing\n");
    return 0;
}
#endif

static FILE *read_file(const char *name) {
    int fd = open(name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *fp = NULL;
    if (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==getuid() && st.st_size<=4096)
        fp = fdopen(fd,"r");
    if (!fp) close(fd);
    return fp;
}

static uint64_t collect_processes(process_sample p[ROLE_COUNT], pid_t window_server) {
    FILE *file = read_file("pids.txt");
    if (file) {
        char line[160], name[32];
        while (fgets(line,sizeof line,file)) {
            int pid;
            uint64_t birth = 0;
            if (sscanf(line,"%31s%d%" SCNu64,name,&pid,&birth)<2 || pid<=0) continue;
            for (int i=0; i<SAMPLER; ++i)
                if (!strcmp(name,role_names[i])) {
                    p[i].counters.pid = pid;
                    p[i].expected_birth = birth;
                }
        }
        fclose(file);
    }
    file = read_file("ui.pid");
    if (file) {
        int pid;
        uint64_t birth = 0;
        if (fscanf(file,"%d%" SCNu64,&pid,&birth)>=1 && pid>0) {
            p[UI].counters.pid = pid;
            p[UI].expected_birth = birth;
        }
        fclose(file);
    }
    p[SAMPLER].counters.pid = getpid();
    p[WINDOW_SERVER].counters.pid = window_server;
    for (int i=0; i<ROLE_COUNT; ++i) collect_process(&p[i]);
    uint64_t peak = PTM_NO_READING;
    file = read_file("queue.txt");
    if (file) {
        if (fscanf(file,"%" SCNu64,&peak)!=1) peak = PTM_NO_READING;
        fclose(file);
    }
    return peak;
}

static const char header[] =
    "unix_ns,mono_ns,awake_ns,scheduled_ns,missed,collection_ns,role,pid,birth_us,source,"
    "proc_mono_ns,proc_awake_ns,start_ticks,elapsed_ns,user_ns,system_ns,cpu_pct,rss_bytes,"
    "footprint_bytes,threads,fds,read_bytes,written_bytes,wakes,read_delta,written_delta,"
    "wakes_delta,queue_peak_bytes,ram_bytes,free_bytes,pressure,swap_used_bytes,swapout_pages,"
    "swapout_delta_pages,thermal,power,front_pid,gpu_pct,gpu_per_core,gpu_process,displays,"
    "logical_cpu_pct,raw_ticks_user_system_idle_nice\n";

static void number(FILE *file, uint64_t value) {
    if (value==PTM_NO_READING) fputs("NA,",file);
    else fprintf(file,"%" PRIu64 ",",value);
}

static void integer(FILE *file, int value) {
    if (value<0) fputs("NA,",file);
    else fprintf(file,"%d,",value);
}

static void percent(FILE *file, double value) {
    if (isfinite(value)) fprintf(file,"%.4f,",value);
    else fputs("NA,",file);
}

typedef struct {
    uint64_t wall, mono, awake, scheduled, missed, cost, peak;
    system_reading system;
    process_sample processes[ROLE_COUNT];
} snapshot;

static void write_snapshot(FILE *csv, FILE *summary, const snapshot *prev, const snapshot *cur,
                           const char *types) {
    const system_reading *s = &cur->system;
    bool continuous = ptm_metrics_interval(prev->mono,cur->mono,prev->awake,cur->awake);
    time_t seconds = (time_t)(cur->wall/1000000000);
    struct tm local;
    char stamp[16];
    localtime_r(&seconds,&local);
    strftime(stamp,sizeof stamp,"%H:%M:%S",&local);
    fprintf(summary,"采样 %s · 采集耗时 %.1f ms\n",stamp,cur->cost/1e6);
    if (s->ram_bytes!=PTM_NO_READING && s->free_bytes!=PTM_NO_READING)
        fprintf(summary,"内存 %.1f GiB · 空闲 %.2f GiB",s->ram_bytes/1073741824.,s->free_bytes/1073741824.);
    else fputs("内存缺测",summary);
    fprintf(summary," · %s · 热状态 %s\n",s->power,
            s->thermal==0 ? "正常" : s->thermal==1 ? "轻微" :
            s->thermal==2 ? "严重" : s->thermal==3 ? "危急" : "未知");
    if (isfinite(s->gpu)) fprintf(summary,"GPU 整机 %.0f%%",s->gpu);
    else fputs("GPU 整机缺测（驱动未提供唯一读数）",summary);
    fputs(" · 无进程或逐核映射\n",summary);
    fputs("逻辑核 · 设备树 P 性能 / E 能效 / ? 未知\n",summary);
    char cores[32*MAX_CPUS]="", ticks[64*MAX_CPUS]="";
    for (unsigned n=0; n<s->count; ++n) {
        double load = continuous && s->count==prev->system.count ?
            core_load(prev->system.ticks[n],s->ticks[n]) : NAN;
        char temp[64], load_text[16]="NA";
        if (isfinite(load)) snprintf(load_text,sizeof load_text,"%.1f",load);
        snprintf(temp,sizeof temp,"%s%u%c:%s",n?"|":"",n,types[n],load_text);
        strlcat(cores,temp,sizeof cores);
        const uint32_t *t = s->ticks[n];
        snprintf(temp,sizeof temp,"%s%u/%u/%u/%u",n?"|":"",t[CPU_STATE_USER],
                 t[CPU_STATE_SYSTEM],t[CPU_STATE_IDLE],t[CPU_STATE_NICE]);
        strlcat(ticks,temp,sizeof ticks);
        fprintf(summary,"%u%c %s%s%s",n,types[n],load_text,isfinite(load)?"%":"",
                n%4==3 || n+1==s->count ? "\n" : "    ");
    }
    if (!s->count) fputs("逻辑处理器计数缺测\n",summary);
    fputs("进程 · 单核 CPU / 常驻内存\n",summary);
    for (int i=0; i<ROLE_COUNT; ++i) {
        const process_sample *p = &cur->processes[i];
        const ptm_counters *c = &p->counters;
        ptm_difference d;
        bool valid = ptm_metrics_delta(&prev->processes[i].counters,c,&d);
        number(csv,cur->wall); number(csv,cur->mono); number(csv,cur->awake);
        number(csv,cur->scheduled); number(csv,cur->missed); number(csv,cur->cost);
        fprintf(csv,"%s,",role_names[i]);
        integer(csv,c->pid>0 ? c->pid : -1);
        number(csv,c->birth_us ? c->birth_us : PTM_NO_READING);
        fprintf(csv,"%s,",p->status);
        number(csv,c->birth_us ? c->mono_ns : PTM_NO_READING);
        number(csv,c->birth_us ? c->awake_ns : PTM_NO_READING);
        number(csv,c->raw_birth ? c->raw_birth : PTM_NO_READING);
        number(csv,valid ? d.elapsed_ns : PTM_NO_READING);
        number(csv,c->user_ns); number(csv,c->system_ns); percent(csv,d.cpu_percent);
        number(csv,p->rss); number(csv,p->footprint); integer(csv,p->threads); integer(csv,p->fds);
        number(csv,c->read_bytes); number(csv,c->written_bytes); number(csv,c->wakes);
        number(csv,d.read_bytes); number(csv,d.written_bytes); number(csv,d.wakes);
        number(csv,i==HOST ? cur->peak : PTM_NO_READING);
        number(csv,s->ram_bytes); number(csv,s->free_bytes); integer(csv,s->pressure);
        number(csv,s->swap_used); number(csv,s->swapouts);
        number(csv,continuous ? difference(prev->system.swapouts,s->swapouts) : PTM_NO_READING);
        integer(csv,s->thermal); fprintf(csv,"%s,",s->power); integer(csv,s->front_pid);
        percent(csv,s->gpu);
        fprintf(csv,"NA,NA,%s,%s,%s\n",s->displays,s->count ? cores : "NA",s->count ? ticks : "NA");
        fprintf(summary,"%s  ",labels[i]);
        if (p->rss==PTM_NO_READING)
            fputs(!strcmp(p->status,"denied") ? "缺测（权限不足）\n" :
                  c->pid>0 ? "缺测（身份待核或已退出）\n" : "未连接\n",summary);
        else {
            if (valid) fprintf(summary,"%.1f%%",d.cpu_percent);
            else fputs("建立基线",summary);
            fprintf(summary," / %.1f MiB\n",p->rss/1048576.);
        }
    }
}

static bool save_snapshot(int fd, const snapshot *prev, const snapshot *cur, const char *types) {
    char *data = NULL;
    size_t count = 0;
    FILE *csv = open_memstream(&data,&count);
    if (!csv) return false;
    int tmp = open("metrics.next",O_CREAT|O_WRONLY|O_EXCL|O_NOFOLLOW,0600);
    FILE *summary = tmp<0 ? NULL : fdopen(tmp,"w");
    if (!summary) {
        if (tmp>=0) close(tmp);
        fclose(csv);
        free(data);
        return false;
    }
    write_snapshot(csv,summary,prev,cur,types);
    bool ok = !ferror(csv) && !ferror(summary);
    if (fclose(csv)) ok = false;
    if (fclose(summary)) ok = false;
    if (ok && write(fd,data,count)!=(ssize_t)count) ok = false;
    free(data);
    if (ok && rename("metrics.next","metrics.txt")) ok = false;
    if (!ok) unlink("metrics.next");
    return ok;
}

int ptm_sampler_main(int argc, char **argv) {
    if (argc!=2 || argv[1][0]!='/' || chdir(argv[1])) return 64;
    struct stat st;
    if (stat(".",&st) || st.st_uid!=getuid()) return 77;
    umask(077);
    int fd = open("samples.csv",O_CREAT|O_APPEND|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0 || flock(fd,LOCK_EX|LOCK_NB) || fstat(fd,&st) || !S_ISREG(st.st_mode) ||
        st.st_nlink!=1 || st.st_uid!=getuid()) return 73;
    if (!st.st_size && write(fd,header,sizeof header-1)!=(ssize_t)(sizeof header-1)) return 74;
    char last;
    if (st.st_size && (pread(fd,&last,1,st.st_size-1)!=1 || last!='\n')) {
        /* Separate a torn final record. The offline reader must flag it. */
        if (write(fd,"\n",1)!=1) return 74;
    }
    unlink("metrics.next");
    signal(SIGTERM,stop_sampler);
    signal(SIGINT,stop_sampler);
    char types[MAX_CPUS];
    read_clusters(types);
    snapshot prev = {0};
    pid_t server = find_window_server(0);
    uint64_t scheduled = monotonic_ns();
    while (!stopping && access("finish",F_OK)!=0) {
        uint64_t now = monotonic_ns();
        if (now < scheduled) {
            struct timespec wait = {.tv_nsec=(long)(scheduled-now)};
            nanosleep(&wait,NULL);
            continue;
        }
        uint64_t missed = (now-scheduled)/PTM_PERIOD_NS;
        scheduled += missed*PTM_PERIOD_NS;
        snapshot cur = {.wall=clock_gettime_nsec_np(CLOCK_REALTIME),.mono=now,.awake=awake_ns(),
                        .scheduled=scheduled,.missed=missed};
        collect_system(&cur.system);
        server = find_window_server(server);
        cur.peak = collect_processes(cur.processes,server);
        cur.cost = monotonic_ns() - now;
        if (!save_snapshot(fd,&prev,&cur,types)) {
            perror("ptm-sampler: write");
            close(fd);
            return 74;
        }
        prev = cur;
        scheduled += PTM_PERIOD_NS;
    }
    return close(fd) ? 74 : 0;
}

#ifndef PTM_METRIC_TEST
int main(int argc, char **argv) { return ptm_sampler_main(argc,argv); }
#endif
