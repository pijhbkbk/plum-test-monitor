/* Three resident services use datagram socket pairs. Each input, reply and
 * correlation value is copied, no borrowed storage crosses thread boundaries. */
enum { CORE, TABLE, PERMISSION, SERVICES };
typedef struct {
    unsigned long long request, generation;
    long long sent_ns;
    ptm_conditions conditions;
    int count;
} exchange;
typedef struct {
    int role, sockets[2];
    ptm_service_trace trace;
    atomic_ullong outstanding;
    unsigned stale_packets, short_packets, overrun;
    watch_run *run;
    pthread_t thread;
    bool started;
} service;

static int channels(int pair[2]) {
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair))
        return -1;
    for (int i = 0; i < 2; i++) {
        if (fcntl(pair[i], F_SETFD, FD_CLOEXEC) || fcntl(pair[i], F_SETFL, O_NONBLOCK)) {
            close(pair[0]);
            close(pair[1]);
            return -1;
        }
    }
    return 0;
}

/* Preflight runs independently. An expired query cannot retain or renew
 * permission. A health commit never waits for the preflight API. */
static int permission_current(watch_run *run, long long now) {
    ptm_permission_view v;
    return ptm_access_observe(&run->access, now, &v) == PTM_ACCESS_OK;
}

// Issuance is periodic, independent of API duration. The single initial phase
// adjustment is an advance, never a postponement or a retry. Do not drain a
// backlog with a burst after suspension. Do not launch a second outstanding call.
static void preflight(watch_run *run) {
    unsigned long long gen = 0;
    long long due = ptm_watch_time(), previous = 0;
    bool aligned = false;
    while (!atomic_load(&run->stopping)) {
        long long now = ptm_watch_time();
        long long target = atomic_load(&run->next_core) - 360 * PTM_MS;
        if (!aligned && previous && target > now && target <= due && target - previous >= PTM_SECOND) {
            due = target;
            aligned = true;
        }
        if (now < due) {
            long long us = (due - now + 999) / 1000;
            usleep((useconds_t)(us < 20000 ? us : 20000));
            continue;
        }
        long long start = ptm_watch_time();
        if (!ptm_access_start(&run->access, ++gen, due, start)) {
            atomic_store(&run->failed, 1);
            break;
        }
        ptm_gate gate = ptm_gate_new(PTM_REQUEST, gen, gen, start, 0, 0, 0);
        long long call = ptm_watch_time();
#ifdef PTM_WATCH_TEST
        if (run->fixture && run->preflight_delay_us) {
            atomic_store(&run->test_request_start, start);
            usleep(run->preflight_delay_us);
        }
#endif
        int granted = run->fixture ? 1 : ptm_screen_permission();
        long long end = ptm_watch_time();
        ptm_reply reply = {.request = gen,
                           .generation = gen,
                           .queued_ns = start,
                           .created_ns = start,
                           .first_ns = end,
                           .last_ns = end,
                           .decoded_ns = end,
                           .identity_ns = end,
                           .valid = true,
                           .complete = true};
        reply.committed_ns = ptm_watch_time();
        int ok = ptm_gate_update(&gate, reply.committed_ns, &reply, PTM_WAIT) == PTM_ACCEPT;
        if (!ptm_access_stage(&run->access, gen, end, granted, ok)) {
            atomic_store(&run->failed, 1);
            break;
        }
        long long published = ptm_watch_time();
        if (!ptm_access_commit(&run->access, gen, published)) {
            atomic_store(&run->failed, 1);
            break;
        }
        ok = atomic_load(&run->access.fresh);
        // A native permission return is a local endpoint, not a socket reply.
        if (timing(run,
                   "{\"kind\":\"permission\",\"access_schema\":2,\"fixture\":%d,\"worker\":%d,\"generation\":%llu,"
                   "\"planned_ns\":%lld,\"start_ns\":%lld,\"call_ns\":%lld,\"end_ns\":%lld,"
                   "\"decision_ns\":%lld,\"deadline_ns\":%lld,\"published_ns\":%lld,"
                   "\"fresh\":%d,\"access\":%d,\"valid_until_ns\":%lld,\"state\":\"%s\"}\n",
                   run->fixture, getpid(), gen, due, start, call, end, (long long)gate.terminal_ns,
                   (long long)gate.deadline_ns, published, ok, granted,
                   ok && granted == 1 ? end + PTM_HEALTH_LIMIT_NS : 0LL,
                   ptm_access_label(!ok            ? PTM_ACCESS_LATE
                                    : granted == 1 ? PTM_ACCESS_OK
                                    : granted == 0 ? PTM_ACCESS_DENIED
                                                   : PTM_ACCESS_MISSING)))
            atomic_store(&run->failed, 1);
        previous = start;
        long long missed = 0;
        due = ptm_next_sample(due, ptm_watch_time(), &missed);
        if (!due || (missed && timing(run, "{\"kind\":\"schedule-gap\",\"channel\":\"permission\","
                                         "\"generation\":%llu,\"missed\":%lld,\"next_ns\":%lld}\n",
                                      gen, missed, due))) {
            atomic_store(&run->failed, 1);
            break;
        }
    }
}

static void *observe(void *context) {
    service *s = context;
    struct pollfd p = {.fd = s->sockets[1], .events = POLLIN};
    while (!atomic_load(&s->run->stopping)) {
        if (poll(&p, 1, 50) <= 0)
            continue;
        exchange row = {0};
        if (recv(p.fd, &row, sizeof row, 0) != sizeof row)
            continue;
        long long call_ns = 0, done_ns = 0;
        if (row.request != 1) {
            ptm_trace_begin(&s->trace, row.generation, row.request, row.sent_ns, ptm_watch_time());
            call_ns = ptm_watch_time();
            if (s->role == TABLE) {
                pid_t pids[8192];
                int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof pids);
                row.count = bytes > 0 && bytes < (int)sizeof pids ? bytes / (int)sizeof(pid_t) : -1;
            } else if (s->run->fixture) {
                row.conditions = (ptm_conditions){.screen = 1,
                                                  .ac = 1,
                                                  .lid = 1,
                                                  .unlocked = 1,
                                                  .pressure = 1,
                                                  .idle_ms = 120000,
                                                  .ws = s->run->ws,
                                                  .ws_birth = s->run->ws_birth};
            } else {
                ptm_watch_environment(&row.conditions);
            }
            done_ns = ptm_watch_time();
            ptm_trace_end(&s->trace, done_ns);
        }
        /* Return the bounded observation first. Journal formatting and a
         * delayed writer have no place in the observation deadline. */
        bool sent = send(p.fd, &row, sizeof row, 0) == sizeof row;
        int issue = sent ? 0 : errno;
        long long send_end = ptm_watch_time();
        if (!sent) {
            if (s->role != TABLE || row.request == 1 ||
                timing(s->run,
                       "{\"kind\":\"table-send-gap\",\"worker\":%d,"
                       "\"generation\":%llu,\"errno\":%d,\"mono_ns\":%lld}\n",
                       getpid(), row.generation, issue, ptm_watch_time()))
                atomic_store(&s->run->failed, 1);
        }
        if (row.request != 1) {
            atomic_store(&s->outstanding, 0);
            // A late completion is retained separately from the closed request.
            long long *t = row.conditions.probe_ns;
            if (timing(s->run,
                       "{\"kind\":\"service\",\"worker\":%d,\"lane\":%d,\"generation\":%llu,"
                       "\"request\":%llu,\"sent_ns\":%lld,\"call_ns\":%lld,\"return_ns\":%lld,"
                       "\"display_ns\":%lld,\"session_ns\":%lld,\"idle_ns\":%lld,\"power_ns\":%lld,"
                       "\"vm_ns\":%lld,\"ws_ns\":%lld,\"send_end_ns\":%lld,\"sent\":%d}\n",
                       getpid(), s->role, row.generation, row.request, row.sent_ns, call_ns, done_ns,
                       t[0], t[1], t[2], t[3], t[4], t[5], send_end, sent))
                atomic_store(&s->run->failed, 1);
        }
        if (s->role == PERMISSION) {
            preflight(s->run);
            break;
        }
    }
    return NULL;
}

static ptm_gate submit(service *s, exchange *row, long long sample, long long health) {
    row->sent_ns = ptm_watch_time();
    ptm_channel channel = row->request == 1  ? PTM_HANDSHAKE
                          : s->role == TABLE ? PTM_TABLE
                                             : PTM_REQUEST;
    ptm_gate gate =
        ptm_gate_new(channel, row->request, row->generation, row->sent_ns, 0, sample, health);
    // A stalled worker cannot fill its socket with generations to be
    // answered later. Never let an auxiliary overrun impersonate a core gap.
    unsigned long long empty = 0;
    if (s->started && !atomic_compare_exchange_strong(&s->outstanding, &empty, row->generation)) {
        s->overrun++;
        ptm_gate_update(&gate, ptm_watch_time(), NULL, PTM_LOST);
    } else if (send(s->sockets[0], row, sizeof *row, 0) != sizeof *row) {
        atomic_store(&s->outstanding, 0);
        ptm_gate_update(&gate, ptm_watch_time(), NULL, PTM_LOST);
    }
    return gate;
}

// A datagram has one receive instant. Discard a mismatched generation;
// never forward a partial packet, a truncated long packet or a late predecessor.
static void receive_one(service *s, ptm_gate *g, exchange *out, ptm_reply *reply) {
    if (g->status != PTM_WAIT)
        return;
    unsigned char bytes[sizeof(exchange) + 1];
    ssize_t size = recv(s->sockets[0], bytes, sizeof bytes, 0);
    long long received = ptm_watch_time();
    if (size == (ssize_t)sizeof(exchange)) {
        exchange incoming;
        memcpy(&incoming, bytes, sizeof incoming);
        ptm_reply r = {.request = incoming.request,
                       .generation = incoming.generation,
                       .queued_ns = incoming.sent_ns,
                       .created_ns = g->created_ns ? g->created_ns : incoming.sent_ns,
                       .first_ns = received,
                       .last_ns = received,
                       .decoded_ns = ptm_watch_time(),
                       .complete = true};
        bool match = ptm_trace_matches(g, &r);
        r.valid = match && (s->role != TABLE || incoming.count >= 0);
        r.identity_ns = ptm_watch_time();
        r.committed_ns = ptm_watch_time();
        ptm_gate_update(g, r.committed_ns, &r, PTM_WAIT);
        if (!match)
            s->stale_packets++;
        else
            *reply = r;
        if (g->status == PTM_ACCEPT)
            *out = incoming;
    } else {
        if (size >= 0)
            s->short_packets++;
        bool hard = size < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK;
        ptm_gate_update(g, received, NULL, hard ? PTM_LOST : PTM_WAIT);
    }
}
static int receive_reply(service *s, ptm_gate *g, exchange *row, ptm_reply *r) {
    struct pollfd p = {.fd = s->sockets[0], .events = POLLIN};
    while (g->status == PTM_WAIT) {
        long long left = g->deadline_ns - ptm_watch_time();
        if (left > 0 && poll(&p, 1, (int)((left + PTM_MS - 1) / PTM_MS)) < 0 && errno != EINTR) {
            ptm_gate_update(g, ptm_watch_time(), NULL, PTM_LOST);
            break;
        }
        receive_one(s, g, row, r);
    }
    return g->status == PTM_ACCEPT;
}
// Service both ready endpoints while the core is pending. Stop immediately
// on core reception; the auxiliary channel has no vote on its commit.
static int receive_core(service *sv, ptm_gate *g, exchange *rows, ptm_reply *reply) {
    while (g[CORE].status == PTM_WAIT) {
        long long end = g[CORE].deadline_ns;
        if (g[TABLE].status == PTM_WAIT && g[TABLE].deadline_ns < end)
            end = g[TABLE].deadline_ns;
        struct pollfd f[2] = {
            {.fd = sv[CORE].sockets[0], .events = POLLIN},
            {.fd = g[TABLE].status == PTM_WAIT ? sv[TABLE].sockets[0] : -1, .events = POLLIN}};
        long long left = end - ptm_watch_time();
        if (left > 0 && poll(f, 2, (int)((left + PTM_MS - 1) / PTM_MS)) < 0 && errno != EINTR) {
            ptm_gate_update(g, ptm_watch_time(), NULL, PTM_LOST);
            break;
        }
        for (int i = 0; i < 2; i++)
            if (f[i].revents || ptm_watch_time() >= g[i].deadline_ns)
                receive_one(sv + i, g + i, rows + i, reply + i);
    }
    return g[CORE].status == PTM_ACCEPT;
}

static int start_service(service *s, watch_run *run, int role) {
    *s = (service){.role = role, .run = run};
    if (channels(s->sockets))
        return -1;
    long long queued = ptm_watch_time();
    if (start_thread(1 + role, &s->thread, observe, s)) {
        close(s->sockets[0]);
        close(s->sockets[1]);
        return -1;
    }
    s->started = true;
    long long created = ptm_watch_time();
    exchange row = {.request = 1, .generation = 1, .sent_ns = queued};
    ptm_gate gate = ptm_gate_new(PTM_HANDSHAKE, 1, 1, queued, created, 0, 0);
    if (send(s->sockets[0], &row, sizeof row, 0) != sizeof row)
        return -1;
    ptm_reply reply = {0};
    int accepted = receive_reply(s, &gate, &row, &reply);
    if (timing(run,
               "{\"kind\":\"handshake\",\"role\":%d,\"queued\":%lld,\"created\":%lld,\"done\":%"
               "lld,\"ok\":%d}\n",
               role, queued, created, (long long)gate.terminal_ns, accepted))
        return -1;
    return accepted ? 0 : -1;
}
