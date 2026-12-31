
/* Independent of the live mailbox. Replay the exact accepted segment and
 * link it to the first sample after protocol draw. Do not treat a straddling
 * read as evidence for either boundary. */
bool ptm_r4_replay(const char *root,const ptm_instance *id,const r4_message *commit,
                    long long draw) {
    char path[PATH_MAX],line[PTM_WINDOW_LINE];
    const r4_word *m=commit->a;
    if (!id || m[R4_LOCK]>=draw || draw>id->end_ns ||
        snprintf(path,sizeof path,"%s/watch/windows/%d.jsonl",root,id->attempt)>=PATH_MAX)return false;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return false;
    FILE *f=fdopen(fd,"r");
    if(!f){close(fd);return false;}
    r4_span span={0};
    r4_message request=*commit,ticket;
    memset(&request.a[R4_ID],0,sizeof(r4_word)*(R4_LENGTH-R4_ID));
    request.a[R4_KIND]=R4_REQUEST;
    bool proved=false,covered=false;
    unsigned seq=0;
    while(fgets(line,sizeof line,f)) {
        ptm_observation a={0};
        if (decode(line,&a) || strcmp(id->run,a.owner.run) || id->attempt!=a.owner.attempt ||
            id->pid!=a.owner.pid || id->birth_us!=a.owner.birth_us || a.owner.fixture!=id->fixture ||
            a.slot!=id->slot || a.generation!=id->generation || a.front_schema!=5 ||
            a.front_seq!=++seq) break;
        if (seq<m[R4_FROM])continue;
        a.owner.launch_ns=id->launch_ns;
        r4_sample p=r4_observed(&a);
        if (seq<=m[R4_SEQ]) {
            bool ready=r4_extend(&span,&p,&request);
            if (!span.count || span.first.seq!=m[R4_FROM] || p.publish>=m[R4_LOCK])break;
            if (seq==m[R4_SEQ]) {
                if (!ready || !r4_issue(&span,&request,m[R4_ISSUED],&ticket) ||
                    !r4_committed(&ticket,commit,draw))break;
                proved=true;
            }
        } else {
            if (!proved || p.begin<=m[R4_LOCK] || p.window!=m[R4_ID] ||
                p.x*2!=m[R4_LEFT] || p.y*2!=m[R4_TOP] ||
                p.w*2!=m[R4_PX_W] || p.h*2!=m[R4_PX_H] ||
                !ptm33_present(&a) || !a.permission || !a.display ||
                a.foreground!=1 || a.front_value!=1 || !a.focused ||
                a.topology_before!=m[R4_PANEL] || a.permission_epoch!=m[R4_ACCESS] ||
                a.identity_ns-a.begin_ns>240*PTM_MS)break;
            if (p.front>=draw && p.cg_begin>=draw) { covered=true;break; }
        }
    }
    bool ok=proved&&covered&&!ferror(f);
    return fclose(f)==0 && ok;
}
