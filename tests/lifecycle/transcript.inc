/* The fixture writes only a previously absent directory under the test root.
 * Each attempt uses its own process identity and raw monotonic clock. */
static FILE *new_file(const char *name) {
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK4(fd >= 0);
    FILE *f = fdopen(fd, "w");
    CHECK4(f != NULL);
    return f;
}

static void transcript(const char *dir) {
    section("ROUNDTRIP");
    CHECK4(dir && *dir == '/' && mkdir(dir, 0700) == 0 && chdir(dir) == 0);
    CHECK4(!mkdir("watch", 0700) && !mkdir("watch/windows", 0700));
    const long long birth = 999, launch = T - 100 * M, candidate = T - 65 * M;
    const long long last_poll = candidate + 200 * M;
    ptm_observation w = full_row(T + M, 1);
    r4_message request, ticket = {0};
    CHECK4(r4_binding(&request, w.owner.run, 19, 7, 4, 234, birth, launch));
    request.a[R4_CANDIDATE] = candidate;
    request.a[R4_FOCUS] = 1;
    request.a[R4_MAIN] = 1;
    request.a[R4_POLL] = 1;

    FILE *activation = new_file("activation.csv");
    CHECK4(fprintf(activation,"3,1,19,4,7,4,234,%lld,%lld\n0,0,0,0,0,0,200000,320000,0\n",
                   birth,launch) > 0);
    CHECK4(fprintf(activation,"1,%lld,0,0,0,1,1,1,0\n",candidate-M) > 0);
    for (int i=1; i<=5; i++)
        CHECK4(fprintf(activation,"3,%lld,%d,%d,%d,1,1,1,1\n",
                       candidate+(i-1)*50*M,i,i,i)>0);
    CHECK4(fprintf(activation,
        "5,%lld,5,5,5,1,1,1,1\n6,%lld,5,5,5,1,1,1,1\n"
        "7,%lld,5,5,5,1,1,1,1\n8,%lld,5,6,6,1,1,1,1\n",
        last_poll+3,last_poll+7,T+153*M,T+218*M)>0);
    CHECK4(!fclose(activation));

    r4_span span = {0};
    FILE *rows = new_file("watch/windows/19.jsonl");
    for (int i=1; i<=5; ++i) {
        w = full_row(T+(i-1)*50*M+M, i);
        w.owner.launch_ns = launch;
        char line[PTM_WINDOW_LINE];
        CHECK4(ptm_window_line(&w,line,sizeof line)>0 && fputs(line,rows)>=0);
        if (i<=3) {
            r4_sample sample = r4_observed(&w);
            CHECK4(r4_extend(&span,&sample,&request)==(i==3));
        }
    }
    CHECK4(!fclose(rows));
    long long issued = T+103*M;
    CHECK4(r4_issue(&span,&request,issued,&ticket));
    r4_message ack=ticket;
    ack.a[R4_KIND]=R4_COMMIT;
    ack.a[R4_CONSUMED]=last_poll+1;
    ack.a[R4_REVIEWED]=last_poll+2;
    ack.a[R4_LOCK]=last_poll+3;
    ack.a[R4_LOOP]=5;
    CHECK4(r4_committed(&ticket,&ack,last_poll+5));
    FILE *h = new_file("handoff-host.csv"), *s = new_file("handoff.csv");
    CHECK4(r4_store_message(h,&request,candidate+2) && r4_store_message(s,&request,candidate+1));
    CHECK4(r4_store_message(h,&ticket,issued+1) && r4_store_message(s,&ticket,last_poll+1));
    CHECK4(r4_store_message(h,&ack,last_poll+5) && r4_store_message(s,&ack,last_poll+4));
    CHECK4(!fclose(h));
    CHECK4(!fclose(s));
}
