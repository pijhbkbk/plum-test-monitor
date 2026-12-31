"""Real isolated C fixtures, lifecycle fault windows and native export checks."""
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import pty
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import zipfile
from contextlib import contextmanager, closing

sys.path.insert(0,str(Path(__file__).resolve().parent))
from snapshot import snapshot_checks
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from audit import audit, rows, verify, require

app, out = (Path(x).resolve() for x in sys.argv[1:3])
out.mkdir(mode=0o700,parents=True,exist_ok=False)
raw_dir = out/'private'
raw_dir.mkdir()
exe = app/'Contents/MacOS/ptm'
ui = exe.with_name('PlumTestMonitor')
plans = Path(__file__).resolve().parents[1]/'plans'
env = dict(PATH='/nonexistent',HOME=str(raw_dir),TMPDIR=str(raw_dir),LANG='en_US.UTF-8')
outcomes = {}
mutations = {}
for path in [exe,exe.with_name('ptm-fixture'),exe.with_name('ptm-sampler'),ui]:
    require(path.resolve(strict=True)==path and path.read_bytes()[:8]==bytes.fromhex('cffaedfe0c000001'), 'image')
log = (out/'integration.log').open('xb')


def run(*args, bad=False,extra=None):
    result = subprocess.run([exe,*args],env=env | (extra or {}),capture_output=True,timeout=20)
    log.write(result.stdout+result.stderr)
    log.flush()
    require(result.returncode>0 if bad else result.returncode==0, str(args[0])+result.stderr.decode())
    return result.stdout.decode()


def read(r):
    return json.loads((r/'status.json').read_text()) if (r/'status.json').exists() else {}


def wait(query,timeout=15):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        obj=query()
        if obj:
            return obj
        time.sleep(.025)
    raise TimeoutError(query.__code__.co_firstlineno)


def plan(*modes):
    src=json.loads((plans/'ordinary.json').read_text())
    src['steps']=[dict(src['steps'][0],id='p'+str(i),args=[mode],
                       depends=[] if not i else ['p'+str(i-1)]) for i,mode in enumerate(modes)]
    return src


def open_zip(src,dst):
    with zipfile.ZipFile(src) as archive:
        require(archive.testzip() is None and all(not p.startswith('/') and '..' not in Path(p).parts
                for p in archive.namelist()),'zip')
        archive.extractall(dst)
    verify(dst)
    return json.loads((dst/'manifest.json').read_bytes())


def export(r,name,scope='all',private=False):
    path=raw_dir/(name+'.zip')
    run('export',r,path,scope,*(['private'] if private else []))
    root=out/name
    m=open_zip(path,root)
    require(m['run_id']==(r/'run.id').read_text(),'run id')
    return root


def command(r,action,point='-',version=0):
    return run('command',r,action,point,str(version),(r/'run.id').read_text()).strip()


def db_rows(r,sql):
    with closing(sqlite3.connect((r/'ledger.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        return db.execute(sql).fetchall()


def once(r):
    wait(lambda:(r/'done').exists())


def record(n,detail,*evidence):
    for path in evidence:
        require((out/path).exists(),str(path))
    require(n not in outcomes,'duplicate case')
    outcomes[n]={'actual':detail,'roots':evidence}
    print(f'PTM-{n:02d}',detail,flush=True)
    (out/'cases.json').write_text(json.dumps(outcomes,ensure_ascii=False,indent=2))


def rejection(name,fn):
    try:
        fn()
    except (ValueError,FileNotFoundError,IndexError) as exc:
        mutations[name]=str(exc)
    else:
        raise AssertionError('missed '+name)


@contextmanager
def trial(name,spec,window=None,terminal=False):
    path=raw_dir/(name+'.json')
    r=raw_dir/name
    if isinstance(spec,str):
        spec=json.loads((plans/(spec+'.json')).read_bytes())
    require(spec['adapter']=='fixture' and all(s['image']=='fixture' for s in spec['steps']),'domain')
    path.write_text(json.dumps(spec,ensure_ascii=False))
    run('preview',path)
    if terminal:
        master,slave=pty.openpty()
        try:
            p=subprocess.run([exe,'start',path,r],env=env,stdin=slave,stdout=slave,stderr=slave,
                             timeout=10,start_new_session=True)
            require(p.returncode==0,'pty')
        finally:
            os.close(slave)
            os.close(master)
    else:
        run('start',path,r,extra={'PTM_TEST_WINDOW':window} if window else {})
    try:
        yield r
    finally:
        run('shutdown',r)
        require(not (r/'pids.txt').exists(),'service remains')


def parsed(name,r):
    root=export(r,name,private=name in ('bytes','slow-writer'))
    data=audit(root)
    (out/(name+'.json')).write_text(json.dumps(data,ensure_ascii=False,indent=2))
    return data


def basic():
    with trial('ordinary','ordinary') as r:
        once(r)
    data=parsed('ordinary',r)
    require(data['launches']==3 and data['handoffs']==[1,2,3] and not data['failures'],'ordinary')
    record(1,'3 次真实启动，3 个本次产物和交接，重试 0','ordinary')
    with trial('twice',plan('XX.')) as r:
        once(r)
    data=parsed('twice',r)
    require(data['history']=={'p0':[1,2,3]} and data['failures']==[1,2] and data['handoffs']==[3] and not data['pending'],'twice')
    record(3,'两次 SIGKILL，复现事件 1 条，第三次交接，待决 0','twice')
    with trial('alternating',plan('XYXX')) as r:
        once(r)
    data=parsed('alternating',r)
    require(data['pending']=={'p0':[4]} and [int(a['raw']) for a in rows(out/'alternating/attempts.csv')]==[9,15,9,9],'alternating')
    record(6,'4 次原始信号为 9、15、9、9，第 4 次 X 累计 3 次','alternating')
    with trial('separate',plan('X.','X.','X.')) as r:
        once(r)
    data=parsed('separate',r)
    require(data['launches']==6 and len(data['history'])==3 and not data['pending'],'points')
    record(7,'3 个不同点各 1 次中断后通过，无跨点待决','separate')
    with trial('negative',plan('negative')) as r:
        once(r)
    data=parsed('negative',r)
    require(data['launches']==1 and not data['handoffs'] and read(r)['attempts'][0]['result']=='功能失败','negative retry')
    with trial('missing',plan('missing')) as r:
        once(r)
    require(parsed('missing',r)['handoffs']==[2],'missing result')


def decisions():
    with trial('decide','demo') as r:
        once(r)
        first=read(r)
        run('shutdown',r)
        run('resume',r)
        wait(lambda:len(db_rows(r,"select seq from events where kind='executor'"))==2)
        time.sleep(.35)
        require(read(r)==first,'restart changed ticket')
        run('command',r,'retry','gate','1','wrong-run',bad=True)
        require(command(r,'retry','gate',1)=='accepted','retry')
        require(command(r,'retry','gate',1)=='duplicate','redundant approval')
        wait(lambda:read(r)['steps'][1]['version']==2)
        require(command(r,'end','gate',2)=='accepted','end')
    d=parsed('decide',r)
    require(d['accepted_retries']==1 and d['launches']==7 and d['pending']=={'gate':[5,7]},'double retry')
    record(9,'批准 v1 投递两次，仅增加 #7，失败后待决升为 v2；错场拒绝','decide')
    for action in ('end','stop'):
        spec=plan('slow','ok')
        spec['steps'][1]['depends']=[]
        with trial(action,spec) as r:
            wait(lambda:db_rows(r,"select pid from attempts where phase='live'"))
            require(command(r,action,'p0')=='accepted','scope')
            wait(lambda:read(r)['attempts'][0]['result']=='受控终止')
            if action=='end':
                once(r)
            else:
                time.sleep(.25)
        d=parsed(action,r)
        require(d['controlled']==[1] and d['launches']==(2 if action=='end' else 1),'stopped')
    record(10,'单项终止后另一项完成，整场停止后新派发 0，操作人和范围见决策表','end','stop')
    record(17,'原始等待值 9，signal.9 发起方 operator，独立崩溃计数 0','end')


def windows():
    for window in ('intent','pre-commit','post-commit'):
        with trial(window,plan('wait','ok'),window=window) as r:
            once(r)
            require((r/'interrupted').read_text()==window,'window')
            require(len(db_rows(r,"select seq from events where kind='executor'"))==2,'executor restart')
        d=parsed(window,r)
        require(d['launches']==2 and d['handoffs']==[1,2],'double dispatch '+window)
    record(13,'意图落盘后执行器退出，托管者接管，重启后两项各 1 次','intent')
    record(14,'提交前与提交后分别中断执行器，两轮各 2 个唯一交接；另测缺产物不交接','pre-commit','post-commit','missing')
    with trial('lost',plan('slow')) as r:
        pid=wait(lambda:db_rows(r,"select parent from attempts where phase='live'"))[0][0]
        lib=ctypes.CDLL('/usr/lib/libproc.dylib')
        path=ctypes.create_string_buffer(4096)
        require(lib.proc_pidpath(pid,path,4096)>0 and Path(os.fsdecode(path.value))==exe,'own host')
        require(any(s.startswith('host '+str(pid)+' ') for s in (r/'pids.txt').read_text().splitlines()),'own run')
        time.sleep(.1)
        os.kill(pid,signal.SIGKILL)
        wait(lambda:read(r)['steps'][0]['state']=='归属待核')
        time.sleep(1.6)
    d=parsed('lost',r)
    require(d['launches']==1 and len(d['gaps'])==1 and not d['handoffs'],'unknown')
    record(15,'直接父进程失联，恢复后原实例状态未知，raw 留空，重复启动 0','lost')


def output():
    spec=plan('silent','stall')
    for s in spec['steps']:
        s['stall_ms']=230
    with trial('stall',spec) as r:
        once(r)
    d=parsed('stall',r)
    require(d['controlled']==[2] and d['handoffs']==[1,3] and d['stream_bytes']==[[0,0]]*3,'silent')
    record(18,'3 次双路均 0 字节，文件进展维持静默项，停滞项受控终止后重试通过','stall')
    with trial('bytes',plan('delayed')) as r:
        once(r)
        safe=export(r,'binary-safe')
        require(rows(safe/'gaps.csv') and (safe/'streams/1/stdout.log').stat().st_size==0,'binary')
    d=parsed('bytes',r)
    for k,tail in [('stdout',b'out-endafter'),('stderr',b'err-end')]:
        require((out/'bytes/streams/1'/(k+'.log')).read_bytes()==bytes(range(256))*4096+tail,'byte mismatch')
    record(19,'双路各 1 MiB 二进制加尾部，stdout 1048588 B，stderr 1048583 B，继承描述符延迟 150 ms 后追加，逐字节一致','bytes','binary-safe')
    with trial('short',plan('ok')) as r:
        once(r)
    d=parsed('short',r)
    a=rows(out/'short/attempts.csv')[0]
    lifetime=int(a['reaped_ns'])-int(a['started_mono'])
    seen=sum(x['pid']==a['pid'] and x['role']=='target' for x in rows(out/'short/samples.csv'))
    require(0<lifetime<10**9 and d['stream_bytes'][0][0]>0,'short process')
    record(20,f'意图至回收 {lifetime/1e6:.3f} ms，目标资源样本 {seen}，输出与等待结果独立可查','short')
    with trial('slow-writer',plan('wait','flood')) as r:
        (r/'simulate-slow').touch()
        wait(lambda:db_rows(r,"select seq from events where kind='gap'"))
        (r/'simulate-slow').unlink()
        once(r)
    d=parsed('slow-writer',r)
    require(d['gaps'] and len(d['handoffs'])==2,'slow queue recovery')
    with trial('live',plan('secret')) as r:
        wait(lambda:(r/'attempts/1/stdout.log').exists() and (r/'attempts/1/stdout.log').stat().st_size>50)
        for key,scope in [('process','attempt:1'),('recent','recent'),('whole','all'),('range',f'range:{time.time()-.3}:{time.time()}')]:
            folder=export(r,key,scope)
            manifest=json.loads((folder/'manifest.json').read_bytes())
            require(not (r/'done').exists() and manifest['scope']==scope,'not in flight')
            require(all(manifest['from_ns']<=int(s['wall_ns'])<=manifest['until_ns'] for s in rows(folder/'streams/1/index.csv')),'offset cutoff')
            require(all(b'mock-' not in p.read_bytes() and 'mock-' not in p.name for p in folder.rglob('*') if p.is_file()),'secret')
        once(r)
        run('export',r,raw_dir/'direct.txt','all','text')
        run('export',r,raw_dir/'direct.csv','all','csv')
        require(b'mock-' not in (raw_dir/'direct.txt').read_bytes() and rows(raw_dir/'direct.csv'),'direct')
    d=parsed('live',r)
    require((out/'whole/streams/1/stdout.log').stat().st_size<d['stream_bytes'][0][0],'cutoff grew')
    record(23,'进程、最近五分钟、自定义区间、全场均在目标运行中导出，清单和偏移一致，跨块跨行标记与文件名未泄露','process','recent','range','whole','live')


def safety():
    spec=plan('slow','ok')
    with trial('protected',spec) as r:
        wait(lambda:db_rows(r,"select pid from attempts where phase='live'"))
        for tag in ('gpuRole / Default','no first frame','GPU query timeout'):
            run('command',r,tag,'-','0',bad=True)
        require(command(r,'confirmed-blackout')=='accepted','blackout')
        wait(lambda:read(r)['attempts'][0]['result']=='保护中断')
        require(command(r,'confirmed-gpu-loss')=='accepted','gpu')
        require(command(r,'host-restart')=='accepted','restart')
        time.sleep(.2)
        require(read(r)['state']=='保护中' and len(read(r)['attempts'])==1,'hold')
        require(command(r,'continue')=='accepted','operator resume')
        once(r)
    d=parsed('protected',r)
    require(d['controlled']==[1] and d['handoffs']==[2,3] and d['gaps'],'protection')
    record(11,'三种确认事件仅在夹具域回放，留下保护缺口，人工替身继续前无新启动，恢复后两次交接','protected')
    record(12,'三个孤立告警未获保护指令资格，确认黑屏立即保护，独立强信号均留证','protected')
    primary,spool=raw_dir/'primary',raw_dir/'spool'
    primary.mkdir();spool.mkdir()
    (primary/'.ptm-volume-id').write_text('test-volume')
    r=raw_dir/'native-bound'
    spec=plan('ok')
    image=exe.with_name('ptm-fixture')
    spec['adapter']='native'
    spec['steps'][0].update(image=str(image),sha256=hashlib.sha256(image.read_bytes()).hexdigest())
    p=raw_dir/'bound.json'
    p.write_text(json.dumps(spec))
    run('start',p,r,extra={'PTM_PRIMARY':str(primary),'PTM_EMERGENCY':str(spool),
                           'PTM_VOLUME_ID':'test-volume','PTM_TEST_WINDOW':'intent'})
    try:
        run('command',r,'retry','p0','1',bad=True)
        run('command',r,'confirmed-blackout','-','0',(r/'run.id').read_text(),bad=True)
        once(r)
        require(not (r/'interrupted').exists() and read(r)['completed']==1,'fixture injection')
    finally:
        run('shutdown',r)
    arch=primary/(r/'run.id').read_text()
    require((r/'archive.status').read_text()=='synced' and
            len(list(arch.glob('*.jsonl')))==len(db_rows(r,'select seq from events')),'archive')
    mutations['test-to-native']='domain injection rejected, bound monitor fixture only'
    spec=plan('ok')
    spec['until_utc_s']=1
    with trial('expired',spec) as r:
        wait(lambda:read(r).get('state')=='时段结束')
        require(not read(r)['attempts'],'expired launch')


def cases_cli():
    """Repeat the lifecycle test without invoking the panel or claiming UI coverage."""
    with trial('menu','demo') as r:
        once(r)
        initial=read(r)
        require(initial['pending']==1 and len(initial['attempts'])==6,'offline decision')
        run('shutdown',r)
        run('resume',r)
        wait(lambda:len(db_rows(r,"select seq from events where kind='executor'"))==2)
        require(read(r)==initial,'ticket changed after service restart')
    check_demo(r,False)
    with trial('offline',plan('slow','ok'),terminal=True) as r:
        wait(lambda:db_rows(r,"select pid from attempts where phase='live'"))
        require(len(read(r)['attempts'])==1 and not (r/'done').exists(),'not in progress')
        once(r)
    require(parsed('offline',r)['handoffs']==[1,2],'background')
    print('NOT_RUN: PTM-08 and PTM-24 GUI parts, UI reconnect and UI exports. CLI controls passed.')


def cases_ui():
    screen=out/'screen'
    r=raw_dir/'menu'
    try:
        subprocess.run([ui,'--self-test',r,app/'Contents/Resources/plans/demo.json',screen],
                       check=True,env=env,stdout=log,stderr=log,timeout=50)
        initial=read(r)
        run('shutdown',r)
        run('resume',r)
        wait(lambda:len(db_rows(r,"select seq from events where kind='executor'"))==2)
        subprocess.run([ui,'--reconnect-test',r,screen],check=True,env=env,
                       stdout=log,stderr=log,timeout=40)
        require(read(r)==initial and initial['pending']==1,'ticket after UI')
        for filename in ('all','recent','process','range'):
            open_zip(screen/(filename+'.zip'),out/('ui-'+filename))
        require(len(rows(out/'ui-process/attempts.csv'))==1,'process selection')
        require(len(rows(out/'ui-recent/attempts.csv'))==6,'recent selection')
    finally:
        if (r/'pids.txt').exists():
            run('shutdown',r)
    check_demo(r,True)
    with trial('offline',plan('slow','ok'),terminal=True) as r:
        wait(lambda:db_rows(r,"select pid from attempts where phase='live'"))
        before=len(read(r)['attempts'])
        panel=subprocess.Popen([ui,'--panel',r],env=env,stdout=log,stderr=log)
        try:
            wait(lambda:(r/'panel-open.txt').exists())
        finally:
            panel.terminate()
            panel.wait(timeout=8)
        require(before==1 and not (r/'done').exists(),'not in progress')
        once(r)
    require(parsed('offline',r)['handoffs']==[1,2],'background')
    record(24,'PATH 无解释器，伪终端和真实 UI 在运行中退出，两次交接成功；重连读取与导出另核','offline','menu','screen')


def check_demo(r,panel):
    snapshots=snapshot_checks(exe,r,raw_dir/'cuts')
    for cut in snapshots:
        k=cut['phase']
        open_zip(raw_dir/'cuts'/(k+'.zip'),out/('cut-'+k))
    (out/'cuts.json').write_text(json.dumps(snapshots,ensure_ascii=False,indent=2))
    d=parsed('menu',r)
    require(d['history']=={'recover':[1,2],'gate':[3,4,5],'independent':[6]} and
            d['pending']=={'gate':[5]} and d['handoffs']==[2,6] and d['accepted_retries']==0,'ui')
    root=out/'menu'
    events=[json.loads(s) for s in (root/'events.jsonl').read_text().splitlines()]
    require([e['detail'] for e in events if e['kind']=='handoff'][0]=='未复现','classification')
    record(2,'#1 信号 9，#2 未复现且交接，原失败仍可查','menu')
    record(4,'#3 至 #5 同类 3 次，待决 1，自动第 4 次 0，独立项 #6 成功','menu',*(['screen'] if panel else []))
    require(all((root/'streams/1'/f).stat().st_size for f in
                ('stdout.log','stderr.log','program.log','cleanup.log')),'companion')
    record(5,'#1 双路输出、程序和清理日志均非空，主因只记 1 次','menu')
    if panel:
        record(8,'关闭面板、退出 UI 并重启后台，原 gate v1 仍待决，无新增派发','menu','screen')


def negative_checks():
    for label,edit in {
        'overwrite-first':lambda lines:lines.pop(1),
        'lose-retry':lambda lines:lines.pop(4),
        'zero-after-reboot':lambda lines:lines.__setitem__(5,lines[5].replace('"3","committed"','"1","committed"')),
    }.items():
        folder=raw_dir/label
        shutil.copytree(out/'menu',folder)
        path=folder/'attempts.csv'
        lines=path.read_text().splitlines(True)
        edit(lines)
        path.write_text(''.join(lines))
        rejection(label,lambda:audit(folder,False))
    for label in ('fourth','approval-twice','tail'):
        folder=raw_dir/label
        shutil.copytree(out/('menu' if label=='tail' else 'decide'),folder)
        if label=='tail':
            p=folder/'streams/1/stderr.log'
            p.write_bytes(p.read_bytes()[:-1])
        else:
            for f in ('events.jsonl','decisions.jsonl'):
                p=folder/f
                events=[json.loads(s) for s in p.read_text().splitlines()]
                for e in events:
                    if e['kind']=='decision':
                        obj=json.loads(e['detail'])
                        if obj['action']=='retry':
                            obj['ack']='rejected' if label=='fourth' else 'accepted'
                            e['detail']=json.dumps(obj)
                p.write_text(''.join(json.dumps(e)+'\n' for e in events))
        rejection(label,lambda:audit(folder,False))
    cases=[]
    for kind in ('cycle','missing','duplicate','resource','wrong-image','script','symlink','unbound'):
        p=plan('ok','ok')
        s=p['steps'][0]
        if kind=='cycle':s['depends']=['p1']
        elif kind=='missing':s['depends']=['no-such-step']
        elif kind=='duplicate':s['id']='p1'
        elif kind=='resource':s['resource']=''
        elif kind=='wrong-image':s['image']=str(exe)
        elif kind=='script':
            script=raw_dir/'noop'
            script.write_text('not executable')
            s['image']=str(script)
        elif kind=='symlink':
            link=raw_dir/'link'
            link.symlink_to(exe.with_name('ptm-fixture'))
            s['image']=str(link)
        else:p=json.loads((plans/'unbound.json').read_bytes())
        spec=raw_dir/(kind+'.json')
        spec.write_text(json.dumps(p))
        run('preview',spec,bad=True)
        cases.append(kind)
    mutations['rejected-before-start']=cases
    (out/'mutations.json').write_text(json.dumps(mutations,ensure_ascii=False,indent=2))


if __name__=='__main__':
    os.umask(0o077)
    basic()
    decisions()
    windows()
    output()
    safety()
    offline = os.environ.get("PTM_OFFLINE_ONLY") == "1"
    if offline:
        cases_cli()
    else:
        cases_ui()
    negative_checks()
    omitted = (8,16,21,22,24) if offline else (16,21,22)
    require(sorted(outcomes)==[i for i in range(1,25) if i not in omitted],'case coverage')
    print('integration',len(outcomes),'cases plus independent controls')
