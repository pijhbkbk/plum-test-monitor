#import "watch_internal.h"
#import "front_sample.h"
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#import <AppKit/AppKit.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/ps/IOPowerSources.h>
#import <mach/mach.h>
#import <sys/sysctl.h>

static BOOL panel(CGRect *bounds) {
    CGDirectDisplayID ids[2];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(2, ids, &count) != kCGErrorSuccess || count != 1 ||
        !CGDisplayIsBuiltin(ids[0]) || CGDisplayIsAsleep(ids[0]) || !CGDisplayIsMain(ids[0]))
        return NO;
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(ids[0]);
    if (!mode)
        return NO;
    CGRect rect = CGDisplayBounds(ids[0]);
    BOOL ok = fabs(CGDisplayModeGetRefreshRate(mode) - 60.0) < 0.01 &&
              CGDisplayModeGetPixelWidth(mode) == 2 * CGRectGetWidth(rect) &&
              CGDisplayModeGetPixelHeight(mode) == 2 * CGRectGetHeight(rect);
    CGDisplayModeRelease(mode);
    if (bounds)
        *bounds = rect;
    return ok;
}

static BOOL console(void) {
    NSDictionary *state = CFBridgingRelease(CGSessionCopyCurrentDictionary());
    return [state[@"kCGSSessionOnConsoleKey"] boolValue] &&
           [state[@"kCGSessionLoginDoneKey"] boolValue] &&
           ![state[@"CGSSessionScreenIsLocked"] boolValue] &&
           [state[@"kCGSSessionUserIDKey"] unsignedIntValue] == getuid();
}

int ptm_screen_permission(void) {
    @autoreleasepool {
        return CGPreflightScreenCaptureAccess();
    }
}

static void window_server(ptm_conditions *out) {
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t n = 0;
    if (sysctl(mib, 4, NULL, &n, NULL, 0) || n > 8192 * sizeof(struct kinfo_proc))
        return;
    n += 32 * sizeof(struct kinfo_proc);
    struct kinfo_proc *rows = malloc(n);
    if (!rows)
        return;
    if (!sysctl(mib, 4, rows, &n, NULL, 0)) {
        for (size_t i = 0; i < n / sizeof(*rows); ++i) {
            struct extern_proc *p = &rows[i].kp_proc;
            if (!strcmp(p->p_comm, "WindowServer") && rows[i].kp_eproc.e_ucred.cr_uid != getuid()) {
                if (out->ws) {
                    out->ws = 0;
                    break;
                }
                out->ws = p->p_pid;
                out->ws_birth = p->p_starttime.tv_sec * 1000000LL + p->p_starttime.tv_usec;
            }
        }
    }
    free(rows);
}

/* No input contents, screen pixels, window titles or unrelated process names
 * are retained. Authorization preflight is performed by a separate worker. */
void ptm_watch_environment(ptm_conditions *out) {
    @autoreleasepool {
        *out = (ptm_conditions){.swapouts = -1, .swap_bytes = -1, .idle_ms = -1};
        out->screen = panel(NULL);
        out->probe_ns[0]=ptm_watch_time();
        out->unlocked = console();
        out->probe_ns[1]=ptm_watch_time();
        out->low_power = NSProcessInfo.processInfo.lowPowerModeEnabled;
        out->thermal = (int)NSProcessInfo.processInfo.thermalState;
        double idle = INFINITY;
        const CGEventType types[] = {1, 3, 5, 6, 10, 12, 22, 25};
        for (size_t i = 0; i < sizeof types / sizeof *types; ++i) {
            double v =
                CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, types[i]);
            if (!isfinite(v) || v < 0) {
                idle = -1;
                break;
            }
            idle = fmin(idle, v);
        }
        if (isfinite(idle) && idle >= 0 && idle < 1e12)
            out->idle_ms = (long long)(idle * 1000);
        out->probe_ns[2]=ptm_watch_time();
        CFTypeRef power = IOPSCopyPowerSourcesInfo();
        if (power) {
            CFStringRef source = IOPSGetProvidingPowerSourceType(power);
            out->ac = source && CFEqual(source, CFSTR(kIOPMACPowerKey));
            CFRelease(power);
        }
        io_registry_entry_t root = IORegistryEntryFromPath(kIOMainPortDefault, "IOService:/");
        if (root) {
            CFTypeRef lid =
                IORegistryEntrySearchCFProperty(root, kIOServicePlane, CFSTR("AppleClamshellState"),
                                                kCFAllocatorDefault, kIORegistryIterateRecursively);
            out->lid = lid && CFEqual(lid, kCFBooleanFalse);
            if (lid)
                CFRelease(lid);
            IOObjectRelease(root);
        }
        out->probe_ns[3]=ptm_watch_time();
        size_t len = sizeof out->pressure;
        if (sysctlbyname("kern.memorystatus_vm_pressure_level", &out->pressure, &len, NULL, 0))
            out->pressure = -1;
        struct xsw_usage swap;
        len = sizeof swap;
        if (!sysctlbyname("vm.swapusage", &swap, &len, NULL, 0))
            out->swap_bytes = (long long)swap.xsu_used;
        host_t host = mach_host_self();
        vm_statistics64_data_t vm;
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        if (host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &count) == KERN_SUCCESS &&
            count == HOST_VM_INFO64_COUNT)
            out->swapouts = (long long)vm.swapouts;
        mach_port_deallocate(mach_task_self(), host);
        out->probe_ns[4]=ptm_watch_time();
        window_server(out);
        out->probe_ns[5]=ptm_watch_time();
    }
}

/* Only the main run loop reads the frontmost application. The health,
 * permission, log and window workers remain independent. A cross-thread
 * call can return late, but cannot populate a later request. */
static pthread_mutex_t front_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t front_ready = PTHREAD_COND_INITIALIZER;
static ptm_front_slot front;
static CFRunLoopSourceRef front_source;
static atomic_bool worker_done;
static int worker_result;

static void capture_front(void *context) {
    (void)context;
    if (atomic_load(&worker_done)) {
        CFRunLoopStop(CFRunLoopGetMain());
        return;
    }
    pthread_mutex_lock(&front_lock);
    uint64_t seq = front.pending && !front.answered ? front.sequence : 0;
    pthread_mutex_unlock(&front_lock);
    if (!seq)
        return;
    @autoreleasepool {
#ifdef PTM_FRONT_TEST
        int pid = ptm_front_test_pid();
#else
        NSRunningApplication *app = NSWorkspace.sharedWorkspace.frontmostApplication;
        int pid = app ? app.processIdentifier : -1;
#endif
        long long now = ptm_watch_time();
        pthread_mutex_lock(&front_lock);
        if (ptm_front_reply(&front, seq, pid, now))
            pthread_cond_signal(&front_ready);
        pthread_mutex_unlock(&front_lock);
    }
}

static void wake_main(void) {
    CFRunLoopSourceSignal(front_source);
    CFRunLoopWakeUp(CFRunLoopGetMain());
}

#ifdef PTM_FRONT_TEST
void ptm_front_test_wake(void) { wake_main(); }
uint64_t ptm_front_test_pending(void) {
    pthread_mutex_lock(&front_lock);
    uint64_t seq = front.pending ? front.sequence : 0;
    pthread_mutex_unlock(&front_lock);
    return seq;
}
#endif

static int foreground(ptm_observation *out) {
    const ptm_instance *id = &out->owner;
    long long begin = out->begin_ns;
    if (!front_source || pthread_main_np())
        return PTM_FRONT_UNKNOWN;
    pthread_mutex_lock(&front_lock);
    if (!ptm_front_begin(&front, id->attempt, id->pid, id->birth_us, begin)) {
        pthread_mutex_unlock(&front_lock);
        return PTM_FRONT_UNKNOWN;
    }
    wake_main();
    while (!front.answered) {
        long long now = ptm_watch_time();
        if (now < begin || now - begin >= 240 * PTM_MS)
            break;
        struct timespec remaining = {.tv_nsec = (long)(240 * PTM_MS - (now - begin))};
        if (pthread_cond_timedwait_relative_np(&front_ready, &front_lock, &remaining))
            break;
    }
    long long now = ptm_watch_time();
    out->front_ns = front.sampled_ns;
    out->front_raw = ptm_front_raw(&front, id->attempt, id->pid, id->birth_us, now);
    int result = ptm_front_take(&front, id->attempt, id->pid, id->birth_us, now);
    pthread_mutex_unlock(&front_lock);
    return result;
}

static void *supervise(void *arg) {
    @autoreleasepool {
        worker_result = ptm_watch_worker((const char *)arg);
    }
    atomic_store(&worker_done, true);
    wake_main();
    return NULL;
}

/* Process entry only. root is argv storage. The source survives until the
 * worker has joined all consumers. No app activation or permission prompt. */
int ptm_watch_main(const char *root) {
    if (!root || !pthread_main_np() || front_source)
        return 64;
    CFRunLoopSourceContext ctx = {0};
    ctx.perform = capture_front;
    CFRunLoopRef loop = CFRunLoopGetMain();
    front_source = CFRunLoopSourceCreate(NULL, 1, &ctx);
    if (!front_source)
        return 70;
    CFRunLoopAddSource(loop, front_source, kCFRunLoopDefaultMode);
    atomic_store(&worker_done, false);
    pthread_t thread;
    int result = 70;
    bool start = true;
#ifdef PTM_FRONT_TEST
    start = !ptm_front_test_fail(0);
#endif
    if (start && !pthread_create(&thread, NULL, supervise, (void *)root)) {
        bool aborted = false;
        while (!atomic_load(&worker_done)) {
            @autoreleasepool {
                // Returning after each source could hide a stop requested by
                // that very callback (HandledSource wins over Stopped).
                SInt32 rc = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, false);
                if (!atomic_load(&worker_done) &&
                    (rc == kCFRunLoopRunStopped || rc == kCFRunLoopRunFinished)) {
                    aborted = true;
                    ptm_watch_cancel();
                    break;
                }
            }
        }
        if (pthread_join(thread, NULL))
            abort(); // Never release the source while any worker can signal it.
        if (!aborted)
            result = worker_result;
    }
    CFRunLoopRemoveSource(loop, front_source, kCFRunLoopDefaultMode);
    CFRunLoopSourceInvalidate(front_source);
    CFRelease(front_source);
    front_source = NULL;
    return result;
}

void ptm_watch_desktop(ptm_observation *out) {
    @autoreleasepool {
        out->front_raw = PTM_FRONT_UNKNOWN;
        out->foreground = foreground(out);
#ifdef PTM_FRONT_TEST
        ptm_front_test_window(out);
        return;
#endif
        CGRect screen = CGRectZero;
        out->display = panel(&screen) && console();
        if (!out->display || !out->permission)
            return;
        /* An on-screen list cannot prove destruction of an old number.
         * Enumerate metadata only. Never retain unrelated window identities,
         * bounds, titles or application names. A failed/empty list is unknown. */
        out->cg_begin_ns = ptm_watch_time();
        CGWindowListOption scope = out->observation_schema ? kCGWindowListOptionAll
                                                           : kCGWindowListOptionOnScreenOnly;
        NSArray *windows = CFBridgingRelease(CGWindowListCopyWindowInfo(
            scope | kCGWindowListExcludeDesktopElements, kCGNullWindowID));
        bool prior_present = false;
        bool complete = windows.count > 0;
        for (NSDictionary *window in windows) {
            NSNumber *owner = window[(__bridge NSString *)kCGWindowOwnerPID];
            NSNumber *number = window[(__bridge NSString *)kCGWindowNumber];
            NSNumber *level = window[(__bridge NSString *)kCGWindowLayer];
            if (!owner || !number || !level) {
                complete = false;
                continue;
            }
            if (out->prior_id && number.intValue == out->prior_id)
                prior_present = true;
            if (owner.intValue != out->owner.pid || level.intValue != 0)
                continue;
            ++out->level_zero;
            if (out->observation_schema && ![window[(__bridge NSString *)kCGWindowIsOnscreen] boolValue])
                continue;
            CGRect rect;
            if (!CGRectMakeWithDictionaryRepresentation(
                    (__bridge CFDictionaryRef)window[(__bridge NSString *)kCGWindowBounds], &rect) ||
                !CGRectContainsRect(screen, rect) || rect.size.width != 640 || rect.size.height < 400 ||
                rect.size.height > 460)
                continue;
            out->x = (int)rect.origin.x;
            out->y = (int)rect.origin.y;
            out->width = (int)rect.size.width;
            out->height = (int)rect.size.height;
            out->window_id = number.intValue;
            ++out->onsite;
        }
        out->cg_end_ns = ptm_watch_time();
        if (complete && out->onsite == 1 && out->level_zero == 1 && out->window_id > 0 &&
            (!out->prior_id || out->window_id == out->prior_id))
            out->surface = 1;
        else if (prior_present || out->level_zero)
            out->surface = 2;
        else if (complete && out->prior_id)
            out->surface = 0;
    }
}

static NSString *text(id obj) { return [obj isKindOfClass:NSString.class] ? obj : @""; }

/* Accept only structured, bounded rows. A single graphics warning, a word
 * match or an isolated render fault is insufficient for a device emergency. */
ptm_log_row ptm_watch_parse(const char *line, size_t size, const char *nonce, int pid, int ws) {
    @autoreleasepool {
        ptm_log_row out = {.kind = PTM_LOG_INVALID};
        if (!size || size > (1U << 20))
            return out;
        NSData *bytes = [NSData dataWithBytes:line length:size];
        NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:bytes options:0 error:NULL];
        if (![obj isKindOfClass:NSDictionary.class])
            return out;
        NSString *type = text(obj[@"eventType"]);
        if ([obj[@"finished"] isKindOfClass:NSNumber.class] && [obj[@"finished"] boolValue] &&
            [obj[@"count"] isKindOfClass:NSNumber.class]) {
            out.kind = PTM_LOG_FOOTER;
            out.count = [obj[@"count"] intValue];
            return out;
        }
        if (!type.length || [type rangeOfString:@"loss" options:NSCaseInsensitiveSearch].length)
            return out;
        if (![type isEqual:@"logEvent"]) {
            if ([@[
                    @"traceEvent", @"signpostEvent", @"stateEvent", @"timesyncEvent",
                    @"activityCreateEvent", @"activityTransitionEvent", @"userActionEvent"
                ] containsObject:type])
                out.kind = PTM_LOG_IGNORE;
            return out;
        }
        id process = obj[@"processID"] ?: obj[@"processIdentifier"];
        if (![process isKindOfClass:NSNumber.class])
            return out;
        out.pid = [process intValue];
        NSString *stamp = text(obj[@"timestamp"]);
        if (stamp.length >= 22) {
            struct tm tm = {0};
            const char *rest = strptime(stamp.UTF8String, "%Y-%m-%d %H:%M:%S", &tm);
            long long ns = 0, unit = 100000000;
            if (rest && *rest == '.') {
                ++rest;
                while (*rest >= '0' && *rest <= '9') {
                    ns += (*rest++ - '0') * unit;
                    unit /= 10;
                }
            }
            int h = 0, m = 0;
            if (rest && (*rest == '+' || *rest == '-') &&
                (sscanf(rest + 1, "%2d%2d", &h, &m) == 2 || sscanf(rest + 1, "%2d:%2d", &h, &m) == 2))
                out.wall_ns =
                    (timegm(&tm) - (*rest == '-' ? -1 : 1) * (3600 * h + 60 * m)) * 1000000000LL + ns;
        }
        out.ws = out.pid == ws && ws > 1;
        NSString *message = text(obj[@"eventMessage"]);
        NSString *system = text(obj[@"subsystem"]);
        NSString *category = text(obj[@"category"]);
        out.kind = out.ws ? PTM_LOG_WS : PTM_LOG_IGNORE;
        if ([system isEqual:@"org.plumlab.TestMonitor.watch"] && out.pid == pid) {
            NSString *prefix = [NSString stringWithFormat:@"PTMW1-%s-", nonce];
            if (![message hasPrefix:prefix])
                return out;
            NSString *suffix = [message substringFromIndex:prefix.length];
            if ([suffix isEqual:@"pulse"]) {
                out.kind = PTM_LOG_HEARTBEAT;
            } else if (suffix.length == 1 && [suffix characterAtIndex:0] >= '0' &&
                       [suffix characterAtIndex:0] <= '7') {
                out.kind = PTM_LOG_MARKER;
                out.number = suffix.intValue;
            } else {
                out.kind = PTM_LOG_INVALID;
            }
            return out;
        }
        BOOL severe = [text(obj[@"messageType"]).lowercaseString isEqual:@"fault"] ||
                      [text(obj[@"messageType"]).lowercaseString isEqual:@"error"];
        if (!severe)
            return out;
        BOOL gpu = [message localizedCaseInsensitiveContainsString:@"GPU reset"] ||
                   [message localizedCaseInsensitiveContainsString:@"GPU restarted"] ||
                   [message localizedCaseInsensitiveContainsString:@"GPU fault"];
        BOOL renderer =
            [system isEqual:@"com.apple.coreanimation"] && [category.lowercaseString isEqual:@"render"];
        if ((out.pid == 0 && gpu) || (out.ws && renderer && gpu))
            out.kind = PTM_LOG_FAULT;
        else if (gpu || renderer)
            out.kind = PTM_LOG_WARNING;
        return out;
    }
}
