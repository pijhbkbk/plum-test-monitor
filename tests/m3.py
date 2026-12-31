"""Native monitor integration. Only the compiled fixture and signed PTM helpers run."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from contextlib import closing, contextmanager

src = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(src/"tests"))
sys.path.insert(0,str(src/'tools'))
from pair_audit import require, unpack, rows, schedule
from replay import unpack as unpack_run


def read(p):
    return json.loads(p.read_bytes())


def wait(f, timeout=60):
    start=time.monotonic()
    while time.monotonic()-start<timeout:
        if f():
            return
        time.sleep(.045)
    raise TimeoutError(f.__code__.co_firstlineno)


def sql(run,query):
    with closing(sqlite3.connect((run/'ledger.sqlite').as_uri()+'?mode=ro',uri=True)) as conn:
        return conn.execute(query).fetchall()


def plan_of(modes,paired=False,allow=True):
    step=read(src/'plans/ordinary.json')['steps'][0]
    data={'name':'M3 synthetic','version':1,'adapter':'fixture','allow_missing_pairs':allow,'steps':[]}
    for i,mode in enumerate(modes):
        item=dict(step,id=f'p{i}',args=[mode],depends=[])
        if paired:
            item.update(unit=f'pair-{i//2}',side='AC'[i%2],mode='pace',
                        depends=[f'p{i-1}'] if i%2 else [])
        data['steps'].append(item)
    return data


class Lab:
    def __init__(self,app,out):
        self.root=out
        self.bin=app/'Contents/MacOS'
        self.exe=self.bin/'ptm'
        self.pin={}
        for name in ('ptm','ptm-watch','ptm-sampler','ptm-fixture'):
            f=self.bin/name
            require(f.resolve()==f and f.read_bytes()[:8]==bytes.fromhex('cffaedfe0c000001'),'component identity')
            self.pin[name]=hashlib.sha256(f.read_bytes()).hexdigest()
        self.private=out/'private'
        self.private.mkdir(parents=True)
        self.env=dict(PATH='/nonexistent',HOME=str(self.private),TMPDIR=str(self.private),LANG='en_US.UTF-8')
        self.notes={}

    def record(self,key,**facts):
        require(key not in self.notes and facts,key)
        print(key,facts,flush=True)
        self.notes[key]=facts
        (self.root/'cases.json').write_text(json.dumps(self.notes,indent=2,ensure_ascii=False))

    def cmd(self,*args,bad=False,extra=None):
        require(args[0] in ('start','preview','command','shutdown','resume','export'),'action scope')
        res=subprocess.run([self.exe,*args],capture_output=True,env=self.env|(extra or {}),timeout=45)
        with (self.private/'run.log').open('ab') as log:
            log.write(res.stdout+res.stderr)
        require(res.returncode>0 if bad else res.returncode==0,res.stderr.decode()[:300])
        return (res.stdout+res.stderr).decode().strip()

    @contextmanager
    def run(self,name,plan,extra=None):
        r=self.private/name
        if isinstance(plan,str):
            file=src/'plans'/(plan+'.json')
            plan=read(file)
        else:
            file=self.private/(name+'.json')
            file.write_text(json.dumps(plan))
        require(plan['adapter'] in ('replay','fixture','metal_fixture') and
                all(s['image']=='fixture' for s in plan['steps']),'fixture binding')
        require(all(hashlib.sha256((self.bin/x).read_bytes()).hexdigest()==v for x,v in self.pin.items()),'changed bundle')
        try:
            self.cmd('start',file,r,extra=extra)
            yield r
        finally:
            if (r/'ledger.sqlite').exists():
                self.cmd('shutdown',r)
                require(not (r/'pids.txt').exists(), 'shutdown')

    def action(self,r,verb,point,version):
        return self.cmd('command',r,verb,point,str(version),(r/'run.id').read_text())

    def archive(self,r,key,scope='all'):
        z=self.root/(key+'.zip')
        self.cmd('export',r,z,scope)
        return unpack(z,False)

    def governance(self):
        for key,action in [('pair-end',True),('hard-end',False)]:
            plan=plan_of(['ok','XXXX','ok','ok'],True,action)
            with self.run(key,plan) as r:
                wait(lambda:(r/'done').exists() and read(r/'status.json')['pending']==1)
                require(len(read(r/'status.json')['attempts'])==6,'no fourth')
                self.cmd('shutdown',r)
                self.cmd('resume',r)
                wait(lambda:len(sql(r,"select seq from events where kind='executor'"))==2)
                require(self.action(r,'end','p1',1)=='accepted','end')
                wait(lambda:read(r/'status.json')['state']==('部分完成' if action else '受阻'))
                if action:
                    wait(lambda:len(read(r/'status.json')['attempts'])==8)
            m,a,pairs,e=self.archive(r,key)
            require(len(a)==(8 if action else 6) and sum(int(x['eligible']) for x in a)==(2 if action else 0),'pair close')
            status=read(r/'status.json')
            require(all(s['state']=='已结束' for s in status['steps'][:2]) and
                    status['blocked']==(0 if action else 2),'paired end status')
            self.record(key,launches=len(a),groups=len(pairs),state=status['state'],blocked=status['blocked'])
        with self.run('negative-pair',plan_of(['ok','negative','ok','ok'],True)) as r:
            wait(lambda:(r/'done').exists())
        _,a,p,e=self.archive(r,'negative-pair')
        require([x['eligible'] for x in a]==['0','0','1','1'] and a[0]['arm_ok']=='1' and
                a[1]['result']=='功能失败' and len(p)==2,'negative pair')
        self.record('negative-pair',eligible=[x['eligible'] for x in a],groups=len(p))
        data=plan_of(['negative','ok','ok'])
        data['steps'][1]['depends']=['p0']
        with self.run('blocked',data) as r:
            wait(lambda:(r/'done').exists())
            if os.environ.get('PTM_OFFLINE_ONLY') == '1':
                print('NOT_RUN: panel capture for blocked state, checking native state and archive')
            else:
                subprocess.run([self.bin/'PlumTestMonitor','--panel',r,'--capture-status'],env=self.env,check=True,timeout=25)
                require((r/'status.png').stat().st_size>1000,'blocked view')
        state=read(r/'status.json')
        _,a,p,e=self.archive(r,'blocked')
        require([x['point'] for x in a]==['p0','p2'] and state['state']=='受阻' and
                state['steps'][1]['block']=='依赖 p0 · 功能失败','unavailable input')
        self.record('blocked',steps=[s['state'] for s in state['steps']],reason=state['steps'][1]['block'])
        with self.run('signature',plan_of(['symptoms'])) as r:
            wait(lambda:(r/'done').exists())
        _,a,p,e=self.archive(r,'signature')
        sig=sql(r,'select checkpoint from failure_signatures order by attempt')
        require(sig==[('CHECK_A',),('CHECK_B',),('CHECK_A',),('CHECK_A',)] and
                [x['attempt'] for x in e if x['kind']=='pending']==[4],'signature count')
        require(all(sum((r/f'attempts/{i}/{s}.log').read_bytes().count(b'event-') for s in ('stdout','stderr'))==10
                    for i in range(1,5)),'companion events')
        self.record('signature',signatures=sig,attempts=4,companions=40,pending=1)
        with self.run('gap',plan_of(['ok']),dict(PTM_FAULT='1:gap')) as r:
            wait(lambda:(r/'done').exists())
        _,a,p,e=self.archive(r,'gap')
        require(len(a)==2 and a[0]['exit_signal']=='9' and a[0]['stream_ok']=='0' and
                a[0]['reason']=='target.signal.9' and not a[0]['signal_origin'],'independent facts')
        self.record('gap',raw=a[0]['raw'],primary=a[0]['reason'],stream_ok=a[0]['stream_ok'])
        with self.run('role',plan_of(['ok']),dict(PTM_ROLE_FAULT='1:host')) as r:
            wait(lambda:(r/'roles.json').exists() and read(r/'roles.json')['pending'])
            time.sleep(.8)
            require(self.action(r,'retry-role','host',1)=='accepted','approve role')
            require(self.action(r,'retry-role','host',1)=='duplicate','duplicate role')
            wait(lambda:read(r/'roles.json')['pending'] and read(r/'roles.json')['pending'][0]['version']==2)
        _,a,p,e=self.archive(r,'role')
        starts=[x for x in e if x['kind']=='role-start' and json.loads(x['detail'])['role']=='host']
        require(len(starts)==4 and len([x for x in e if x['kind']=='role-pending'])==2 and
                all(t['mono_ns']-s['mono_ns']>=delay for s,t,delay in zip(starts,starts[1:],[300000000,600000000])),'role limit')
        self.record('role',manual=1,starts=len(starts),requests=2,targets=sum(bool(x['pid']) for x in a))

    def cutoffs(self):
        with self.run('restart',plan_of(['X.','ok'],True),dict(PTM_TEST_WINDOW='verify')) as r:
            wait(lambda:(r/'done').exists())
        _,a,p,e=self.archive(r,'restart')
        require(len(a)==3 and [x['pair_attempt'] for x in a]==['1','2','2'] and
                [x['ordinal'] for x in a]==['1','2','1'] and
                [x['verification'] for x in a]==['2','1','1'] and
                sum(x['kind']=='pair-commit' for x in e)==1,'claim generation')
        self.record('restart',generations=[x['verification'] for x in a],attempts=3)
        with self.run('cuts',plan_of(['ok','X.'],True)) as r:
            wait(lambda:(r/'done').exists())
        _,a,p,e=self.archive(r,'cuts')
        require(len(a)==4 and [x['eligible'] for x in a]==['0','0','1','1'],'full pair')
        for k,attempt,kind,state in [('half',2,'launch','open'),('retire',2,'pair-retire','retired'),
                                     ('replacement',4,'launch','open')]:
            i=next(j for j,x in enumerate(e) if x['attempt']==attempt and x['kind']==kind)
            ns=(e[i]['wall_ns']+e[i+1]['wall_ns'])//2
            m,aa,pp,ee=self.archive(r,k,f'range:0:{ns/1e9:.9f}')
            require(pp[-1]['state']==state and not any(int(x['eligible']) for x in aa) and
                    all(x['wall_ns']<=m['until_ns'] for x in ee),'cut '+k)
        for key,scope,count in [('only','attempt:3',0),('recent','recent',2)]:
            m,aa,pp,ee=self.archive(r,key,scope)
            require(sum(int(x['eligible']) for x in aa)==count,key)
        self.record('cutoffs',before=0,retired=0,half=0,recent=2,only=0)
        # A later export cannot rewrite an already published archive.
        original=(self.root/'cuts.zip').read_bytes()
        self.cmd('export',r,self.root/'cuts.zip','all',bad=True)
        require((self.root/'cuts.zip').read_bytes()==original,'overwritten export')
        self.record('exclusive',existing_file_unchanged=True)

    def single_frame_mutation(self):
        # Use an independent, disposable, fully signed fixture. Preserve its
        # original file and ledger. Substitute only a copy of one projection.
        with self.run('changed','metal-fixture') as copy:
            wait(lambda:(copy/'done').exists(),120)
            require(read(copy/'status.json')['completed']==34,'mutation reference')
        _,reference,_,_=self.archive(copy,'unchanged-reference')
        require(sum(int(row['eligible']) for row in reference)==34,'baseline projection')
        path=copy/'attempts/11/raw/steady.csv'
        retained=self.private/'unchanged-steady.csv'
        path.rename(retained)
        try:
            path.write_bytes(retained.read_bytes()+b'1,2\n')
            meta,bad,_,_=self.archive(copy,'changed')
            require(meta['assembly_state']==1 and sum(int(row['eligible']) for row in bad)==32 and
                    bad[10]['reason']=='score.evidence.changed' and
                    bad[10]['eligible']==bad[11]['eligible']=='0','post-seal replacement')
            require(sql(copy,"select sum(eligible) from attempts where id in (11,12)")[0][0]==2,
                    'ledger mutation')
        finally:
            retained.replace(path)
        require(self.archive(copy,'restored-reference')[1]==reference,'unmodified fixture restored')
        self.record('changed',ineligible=[11,12],source_unchanged=True)

    def metal(self):
        message=self.cmd('preview',src/'plans/metal.json',bad=True)
        require('7200' in message and '7495' in message and 'C Editor' in message and
                '时钟' in message and '输出目录' in message,'preview gaps')
        (self.root/'preview.txt').write_text(message+'\n')
        self.record('preview',real_started=0,capabilities='unbound')
        for key,env in [('shape',{}),('first-arm',{'PTM_FAULT':'11:X'}),
                        ('arm-invalid',{'PTM_METAL_FAULT':'23:short-frames'})]:
            with self.run(key,'metal-fixture',env) as r:
                wait(lambda:(r/'done').exists(),120)
                state=read(r/'status.json')
                require(state['completed']==34 and not state['blocked'] and not state['pending'],
                        f'{key}: closed before 34: {state["current"]}')
            m,a,p,e=self.archive(r,key)
            require(m['gaps']==0 and m['engine_scores']==0,'domain or loss')
            require(len(a)==(34 if key=='shape' else 35) and sum(int(x['eligible']) for x in a[10:])==24,'arm totals')
            require(sum(row['kind']=='metal-seal' for row in e)==34,'seal count')
            require(all(not (r/'attempts'/x['id']/'receipt').exists() for x in a),'generic receipt')
            # The first five launch the fixture directly. Each visual step must
            # launch the exact signed derivative of its own pinned source.
            bound=read(r/'assembly/manifest.json')
            require(all(x['image_sha']==self.pin['ptm-fixture'] for x in a[:5]),'editor fixture pin')
            for row in a[5:]:
                side='C' if row['point']=='C-service' else row['side']
                source=self.bin.parent/'Helpers'/f'PTM-{side}.app/Contents/MacOS/PlumRTS'
                target=r/'assembly'/side/'PlumRTS.app/Contents/MacOS/PlumRTS'
                require(bound[side]['source_image_sha256']==hashlib.sha256(source.read_bytes()).hexdigest()
                        and row['image_sha']==bound[side]['launch_image_sha256']
                        ==hashlib.sha256(target.read_bytes()).hexdigest()
                        and bound[side]['source_image_sha256']!=row['image_sha'],'signed target pin')
                if row['arm_ok']=='1':
                    require((r/'attempts'/row['id']/'raw/fixture-pack.sha256').read_text()==bound['pck_sha256'],
                            'fixture opened different package')
            require(all((r/'attempts'/x['id']/name).is_dir() for x in a
                        for name in ('home','tmp','cache','config','data','runtime','state')),'isolated directories')
            root=self.root/key
            unpack_run(self.root/(key+'.zip'),root)
            from score_audit import audit
            result=audit(root)
            initial=sum(result[mode]['first']['complete_pairs'] for mode in ('pace','free'))
            final=sum(result[mode]['final']['complete_pairs'] for mode in ('pace','free'))
            require(initial==(12 if key=='shape' else 11) and final==12,'independent pair count')
            watch=root/'watch'
            markers=[len((watch/name).read_text().splitlines()) for name in ('markers-a.jsonl','markers-b.jsonl','archive.jsonl')]
            we=[json.loads(s) for s in (watch/'events.jsonl').read_text().splitlines()]
            require(markers==[16,16,8] and any(x['kind']=='delivery' and x['receipts']==40 for x in we) and
                    any(x['kind']=='fixture-simulated-idle' and x['qualified']==1 for x in we) and
                    any(x['kind']=='core' and x['status']==1 for x in we) and
                    we[-1]['kind']=='tail' and we[-1]['rc']==0,'watch evidence')
            self.record(key,launches=len(a),initial=initial,final=final,receipts=markers,
                        qualified_engine=0,events=m['cutoff'])
            if key=='shape':
                # A copied tree necessarily has new clock inodes. This is a
                # shared-provenance fault, not a single-frame mutation.
                relocated=self.private/'relocated'
                shutil.copytree(r,relocated)
                copied,invalid,_,_=self.archive(relocated,'relocated')
                require(copied['assembly_state']==-1 and copied['gaps']>0 and
                        sum(int(row['eligible']) for row in invalid)==5 and
                        all(row['reason']=='score.evidence.changed' for row in invalid[5:]),
                        'relocated signed assembly was reused')
                self.record('relocated',release_rejected=29,editor_preserved=5)
                self.single_frame_mutation()
                # Kill only this test's own in-flight export after mkstemp.
                path=self.private/'cancelled.zip'
                proc=subprocess.Popen([self.exe,'export',r,path,'all'],env=self.env,stdout=subprocess.DEVNULL)
                try:
                    wait(lambda:list(path.parent.glob(path.name+'.*')) or proc.poll() is not None,10)
                    require(proc.poll() is None,'no export window')
                    proc.terminate()
                    proc.wait(timeout=6)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=6)
                require(proc.returncode<0 and not path.exists(),'published partial export')
                self.cmd('export',r,path,'all')
                require(unpack(path,False)[1]==a,'export resumed with different ledger')
                self.record('cancelled',partial_published=False,reexport=len(a))
        for fault,slot in [('negative',1),('bad-xml',1),('bad-cache',3),('bad-pck',5),
                           ('backend',6),('focus',6),('no-draw',6),('free-lock',23)]:
            with self.run(fault,'metal-fixture',{'PTM_METAL_FAULT':f'{slot}:{fault}'}) as r:
                wait(lambda:sql(r,f"select result from attempts where id={slot} and phase='committed'"))
                row=sql(r,f"select result,reason,raw from attempts where id={slot}")[0]
                if fault=='negative':
                    wait(lambda:(r/'done').exists())
                    require(row[0]=='功能失败' and row[2]==256 and read(r/'status.json')['blocked']==33 and
                            len(read(r/'status.json')['attempts'])==1,'negative XML retried')
                else:
                    require(row[0]=='中断' and row[1]=='proof.invalid',fault+' accepted or unrelated failure')
                    wait(lambda:sql(r,f"select id from attempts where id>{slot} and point=(select point from attempts where id={slot}) and arm_ok=1"))
                    self.action(r,'pause','-',0)
            m,a,p,e=self.archive(r,fault)
            require(not sum(int(x['eligible']) for x in a if x['id']==str(slot)), 'bad arm')
            if fault == 'focus':
                # Only an isolated failure. Do not reinterpret the fixture's
                # incorrect starting focus as a proven end-of-run transition.
                from audit_m32 import replay_control
                folder = self.root/'focus-evidence'
                unpack_run(self.root/'focus.zip', folder)
                replay_control(folder)
                observed = rows((folder/'smoke-observations.csv').read_bytes())
                first, = [v for v in observed if int(v['id']) == slot]
                require(first['process_symptom'] == 'proof.invalid' and first['scene'] == 'NA'
                        and first['window_status'] == 'NA' and first['scored'] == '0',
                        'uncorroborated smoke attribution')
                require('场景证据' in (folder/'report.md').read_text(), 'missing smoke report')
            self.record(fault,point=a[slot-1]['point'],attempt=slot,result=row[0],reason=row[1],
                        raw=row[2],recovered=fault!='negative')


if __name__=='__main__':
    os.umask(0o077)
    lab=Lab(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
    lab.metal()
    lab.governance()
    lab.cutoffs()
