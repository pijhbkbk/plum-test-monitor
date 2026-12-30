static int transport_alive(watch_run *run, long long now) {
    if (run->fixture)
        return !atomic_load(&run->failed);
    long long a = atomic_load(&run->primary_ns), b = atomic_load(&run->ws_ns);
    long long disk = atomic_load(&run->archive_ns);
    return a && b && disk && now - a < 7 * PTM_SECOND && now - b < 9 * PTM_SECOND &&
           now - disk <= 45 * PTM_SECOND && !atomic_load(&run->failed);
}

static int fresh_transport(watch_run *run, long long now) {
    return permission_current(run, now) && transport_alive(run, now);
}

static int commit(watch_run *run, service services[], ptm_readiness *state, ptm_snapshot *snap,
                  ptm_conditions *previous, unsigned long long generation, long long scheduled) {
    long long begin = ptm_watch_time(), last = state->health.held ? 0 : state->health.last_ns;
    exchange rows[SERVICES] = {0};
    ptm_gate gates[SERVICES];
    ptm_reply replies[SERVICES] = {0};
    for (int i = 0; i < PERMISSION; i++) {
        rows[i].generation = generation;
        rows[i].request = generation * SERVICES + i;
        gates[i] = submit(&services[i], &rows[i], begin, last);
    }
    int core_ok = receive_core(services, gates, rows, replies);
    ptm_permission_view auth;
    ptm_access_reason auth_status = ptm_access_observe(&run->access, ptm_watch_time(), &auth);
    int permission = auth_status == PTM_ACCESS_OK;
    ptm_conditions *sample = &rows[CORE].conditions;
    long long valid_at = ptm_watch_time();
    bool complete = core_ok && permission && sample->ac && sample->screen && sample->unlocked &&
                    sample->lid && !sample->low_power && sample->ws == run->ws &&
                    sample->ws_birth == run->ws_birth && sample->swapouts >= 0 &&
                    sample->swap_bytes >= 0 && (sample->pressure == 1 || sample->pressure == 2) &&
                    sample->thermal == 0 && sample->idle_ms >= 30000 && transport_alive(run, valid_at);
    bool paging = previous->swapouts >= 0 &&
                  (sample->swapouts != previous->swapouts || sample->swap_bytes > previous->swap_bytes);
    if (core_ok)
        *previous = *sample;
    ptm_gate core = ptm_gate_new(PTM_CORE, rows[CORE].request, generation, begin, 0, begin, last);
    ptm_reply done = replies[CORE];
    done.queued_ns = done.created_ns = begin;
    done.identity_ns = valid_at;
    if (permission && !ptm_access_same(&run->access, ptm_watch_time(), &auth)) {
        permission = 0;
        complete = false;
        auth_status = PTM_ACCESS_UNSTABLE;
    }
    done.committed_ns = ptm_watch_time();
    ptm_gate_update(&core, done.committed_ns, &done, complete ? PTM_WAIT : PTM_LOST);
    if (core.status == PTM_WAIT)
        ptm_gate_update(&core, ptm_watch_time(), NULL, PTM_LOST);
    bool was_held = state->health.held;
    bool ready = ptm_ready_update(state, &core, complete, !paging);
    const char *reason = !core_ok                                           ? "watch.core-timeout"
                         : !permission                                      ? "watch.permission"
                         : !sample->screen                                  ? "watch.screen"
                         : !sample->unlocked                                ? "watch.console"
                         : !sample->ac || !sample->lid || sample->low_power ? "watch.power"
                         : sample->ws != run->ws || sample->ws_birth != run->ws_birth
                             ? "watch.ws-identity"
                         : sample->thermal != 0            ? "watch.thermal"
                         : sample->idle_ms < 30000         ? "watch.active-input"
                         : !transport_alive(run, valid_at) ? "watch.route-stale"
                                                           : "watch.core-blind";
    if (state->health.held && !was_held)
        fault(run, reason, 0);
    if (atomic_load(&run->emergency))
        return -1;
    ptm_service_times ct = ptm_trace_get(&services[CORE].trace, &gates[CORE], &replies[CORE]);
    if (timing(run,
               "{\"kind\":\"core\",\"fixture\":%d,\"generation\":%llu,\"queued_ns\":%lld,"
               "\"reply_ns\":%lld,\"decoded_ns\":%lld,\"identity_ns\":%lld,\"committed_ns\":%lld,"
               "\"deadline_ns\":%lld,\"status\":%d,\"held\":%d,\"blind_from\":%lld,"
               "\"blind_until\":%lld,\"permission\":%d,\"screen\":%d,\"console\":%d,\"ac\":%d,"
               "\"lid\":%d,\"low_power\":%d,\"idle_ms\":%lld,\"thermal\":%d,\"pressure\":%d,"
               "\"swapouts\":%lld,\"swap_bytes\":%lld,\"qualified\":%d,"
               "\"timing_schema\":1,\"request_id\":%llu,\"sent_ns\":%lld,\"health_base_ns\":%lld,"
               "\"request_deadline_ns\":%lld,\"decision_ns\":%lld,\"request_status\":%d,"
               "\"worker_begin_ns\":%lld,\"worker_end_ns\":%lld}\n",
               run->fixture, generation, begin, ct.reply_ns, (long long)done.decoded_ns, valid_at,
               (long long)core.terminal_ns, (long long)core.deadline_ns, core.status,
               state->health.held, (long long)state->health.blind_from_ns,
               (long long)state->health.blind_until_ns, permission, sample->screen, sample->unlocked,
               sample->ac, sample->lid, sample->low_power, sample->idle_ms, sample->thermal,
               sample->pressure, sample->swapouts, sample->swap_bytes, ready, rows[CORE].request,
               rows[CORE].sent_ns, last, (long long)gates[CORE].deadline_ns,
               (long long)gates[CORE].terminal_ns, gates[CORE].status, ct.begin_ns, ct.end_ns))
        return -1;
    snap->committed = state->health.last_ns;
    snap->generation = (long long)generation;
    snap->condition = ready ? 0 : PTM_WAITING;
    strlcpy(snap->reason,
            ready                ? "ok"
            : state->health.held ? reason
                                 : "watch.stabilizing",
            sizeof snap->reason);

    if (gates[TABLE].status == PTM_WAIT)
        receive_one(services + TABLE, gates + TABLE, rows + TABLE, replies + TABLE);
    if (ptm_write_status(run->root, snap))
        return -1;
    /* Optional table is checked after core commit. A timeout can never
       refresh the heartbeat or cancel a healthy target. */
    int table = receive_reply(&services[TABLE], &gates[TABLE], &rows[TABLE], &replies[TABLE]);
    ptm_service_times tt = ptm_trace_get(&services[TABLE].trace, &gates[TABLE], &replies[TABLE]);
    if (timing(run,
               "{\"kind\":\"table\",\"generation\":%llu,\"sent_ns\":%lld,\"end_ns\":%lld,"
               "\"valid\":%d,\"count\":%d,\"timing_schema\":1,\"request_id\":%llu,"
               "\"sample_ns\":%lld,\"health_base_ns\":%lld,\"request_deadline_ns\":%lld,"
               "\"decision_ns\":%lld,\"request_status\":%d,\"reply_ns\":%lld,"
               "\"worker_begin_ns\":%lld,\"worker_end_ns\":%lld}\n",
               generation, rows[TABLE].sent_ns, (long long)gates[TABLE].terminal_ns, table,
               table ? rows[TABLE].count : -1, rows[TABLE].request, begin, last,
               (long long)gates[TABLE].deadline_ns, (long long)gates[TABLE].terminal_ns,
               gates[TABLE].status, tt.reply_ns, tt.begin_ns, tt.end_ns))
        return -1;
    if (timing(
            run,
            "{\"kind\":\"service-gate\",\"worker\":%d,\"generation\":%llu,\"planned_ns\":%lld,"
            "\"permission_generation\":%llu,\"permission_inflight\":%llu,\"permission_state\":\"%s\","
            "\"access_schema\":2,\"source_start_ns\":%lld,\"published_ns\":%lld,"
            "\"stamp_ns\":%lld,\"table_decode_ns\":%lld,\"table_identity_ns\":%lld,"
            "\"sent_meta\":%llu,\"consumed_meta\":%llu,\"stale_replies\":%u,"
            "\"malformed_replies\":%u,\"busy_skips\":%u}\n",
            getpid(), generation, scheduled, auth.completed,
            auth.requested != auth.completed ? auth.requested : 0ULL, ptm_access_label(auth_status),
            auth.source_start_ns, auth.published_ns, auth.stamp_ns, (long long)replies[TABLE].decoded_ns, (long long)replies[TABLE].identity_ns,
            PTM_META_COUNTERS(run), services[0].stale_packets + services[1].stale_packets,
            services[0].short_packets + services[1].short_packets,
            services[0].overrun + services[1].overrun))
        return -1;
    return 0;
}
