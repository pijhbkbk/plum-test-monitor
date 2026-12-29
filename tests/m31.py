"""M3.1 regression. Only PTM and the project's isolated native fixtures run.
No production live entry, external materials or actual device faults.
"""
import copy
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import time
import zipfile

source = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(source/"tests"), str(source/"tools")]
from m3 import Lab, read, sql, wait
from pair_audit import require, unpack
from replay import unpack as extract
from score_audit import audit
from diagnose_exit import PINS, diagnose, digest, expected_error


def sha(path):
    return digest(path.read_bytes())


def filemap(path):
    return {str(p.relative_to(path)):sha(p) for p in path.rglob("*") if p.is_file()}


def sign(app, extra=()):
    subprocess.run(['/usr/bin/codesign','--force','--sign','-','--timestamp=none',*extra,app],
                   capture_output=True,check=True,timeout=15)
    subprocess.run(['/usr/bin/codesign','--verify','--deep','--strict',app],
                   capture_output=True,check=True,timeout=15)


class Regression(Lab):
    def __init__(self, product, lab, out):
        super().__init__(lab, out)
        self.production = product/"Contents/MacOS/ptm"
        self.sources = self.bin.parent/"Helpers"
        self.frozen = filemap(self.sources)
        self.fixture = source/"plans/metal-fixture.json"

    def previews(self):
        for name in ("metal", "metal-fixture"):
            template=read(source/"plans"/(name+".json"))
            previous=copy.deepcopy(template)
            previous["profile"].pop("release_pack")
            previous["profile"]["revision"]="r10-ptm-1"
            old=["--main-pack","{attempt}/PlumRTS.pck"]
            cases=0
            def reject(data, ordered=()):
                nonlocal cases
                cases+=1
                file=self.private/"candidate.json"
                file.write_text(json.dumps(data))
                proc=subprocess.run([self.production,"preview",file],env=self.env,capture_output=True,
                                    timeout=12)
                msg=(proc.stdout+proc.stderr).decode()
                require(proc.returncode==2 and "未完成" in msg, name+" expected refusal")
                for index in ordered:
                    step=template["steps"][index]
                    role="C" if index==9 else step["side"]
                    require(f"{role} Release {step['id']} · 参数 #" in msg, f"location {index}")
                return msg
            for step in previous["steps"][5:]:
                step["args"][:0]=old
            why=reject(previous,range(5,34))
            require(why.count("禁止 --main-pack")==29, "must list every incompatible step")
            (self.root/(name+"-legacy.txt")).write_text(why)
            for i in range(5,34):
                for fragment in (old,old[:1],old[1:]):
                    doc=copy.deepcopy(template)
                    doc["steps"][i]["args"][:0]=fragment
                    reject(doc,[i])
            for f in (lambda a:a.extend(old),lambda a:a.insert(0,"--path"),
                      lambda a:a.remove("--out={attempt}/raw"),lambda a:a.__setitem__(7,"1"),
                      lambda a:a.reverse()):
                doc=copy.deepcopy(template)
                f(doc["steps"][8]["args"])
                reject(doc,[8])
            for f in (lambda d:d["steps"][1]["args"].remove("--path"),
                      lambda d:d["steps"][4]["args"].remove("--export-pack"),
                      lambda d:d["steps"][9].update(side="A"),
                      lambda d:d["steps"][9].update(mode="free"),
                      lambda d:d["steps"].pop(9),
                      lambda d:d["steps"][10].update(timeout_ms=210001),
                      lambda d:d["steps"][10].update(mode="free"),
                      lambda d:d["steps"][10].update(side="C"),
                      lambda d:d["steps"][11].update(depends=[]),
                      lambda d:d["steps"].__setitem__(slice(10,12),d["steps"][10:12][::-1]),
                      lambda d:d["budget"].update(total_s=7201),
                      lambda d:d["profile"].update(screen=False),
                      lambda d:d["profile"].update(release_pack="unknown"),
                      lambda d:d["profile"].update(live_score=True),
                      lambda d:d.update(live_score=True)):
                doc=copy.deepcopy(template)
                f(doc)
                why=reject(doc)
                require("模板" in why or "场景协议" in why or "拒绝更改" in why, "independent refusal")
            self.record("preview-"+name,rejections=cases,full_legacy=29,mutations=87,launches=0)
        require(not list(self.private.glob("**/ledger.sqlite")), "preview created a run")

    def exits(self):
        root = self.private/"no ledger"
        plan="1"*64
        args=["--main-pack","{attempt}/PlumRTS.pck"]
        step=dict(id="smoke-pace-A",side="A",stage="smoke-pace-A",sha256=PINS["A"],args=args)
        row=dict(id="1",point=step["id"],phase="committed",input_hash=plan,image_sha=PINS["A"],
                 parent="90",pid="91",birth="92",boot="fixture",raw="256",exit_code="1",
                 exit_signal="",cause="",signal_origin="",stream_ok="1")
        err=expected_error("A")
        info=dict(pid=91,birth_us=92,parent=90,sha=PINS["A"],confirmed=1,
                  argv_sha256=digest(b"--main-pack\0"+str(root/"attempts/1/PlumRTS.pck").encode()+b"\0"))
        events=[dict(kind=k,seq=i,attempt=1,boot="fixture",source=90,detail=v) for i,(k,v) in
                enumerate([("launch",json.dumps(info)),("waitpid",json.dumps(dict(raw=256,source=""))),
                           ("bytes",json.dumps(dict(out=0,err=len(err)))),("tail","complete"),
                           ("commit","target.exit.1")],1)]
        index=[dict(seq="1",offset="0",original_offset="0",length=str(len(err)),stream="1",stored="1")]
        require(diagnose(row,step,root,events,err,index,plan)["bytes"]==len(err),"missing diagnosis")
        trials=[(row,step,err[:-1],index),(row,step,b"x"+err[1:],index),
                (row,step,b"x"*len(err),index),(dict(row,cause="operator"),step,err,index),
                (dict(row,raw="9",exit_signal="9"),step,err,index),
                (dict(row,stream_ok="0"),step,err,index),(dict(row,image_sha=PINS["C"]),step,err,index),
                (row,dict(step,args=args+["--"]),err,index),(row,step,err,[])]
        for r,s,b,j in trials:
            require(diagnose(r,s,root,events,b,j,plan) is None,"false diagnostic")
        self.record("I04",positive=1,rejected=len(trials),processes=0)

    def gate(self):
        for fault in ["budget","watch-loss","emergency"]:
            with self.run(fault,"metal-fixture",dict(PTM_M31_FAULT="1:"+fault)) as r:
                wait(lambda:sql(r,"select detail from events where kind='fixture-assembly-cut'"))
                time.sleep(.25)
                require(sql(r,"select count(*) from attempts")==[(5,)] and
                        not sql(r,"select * from assembly") and not (r/"assembly").exists(),
                        "no target after losing admission")
            self.record("gate-"+fault,editor=5,release=0,synthetic=True)
        for fault in ["copy-A","copy-C","sign-A","sign-C","verify-A","verify-C","publish",
                      "interrupt-copy","interrupt-before","interrupt-after","commit"]:
            with self.run(fault,"metal-fixture",dict(PTM_M31_FAULT="1:"+fault)) as r:
                if fault=="commit":
                    wait(lambda:(r/"done").exists() and read(r/"status.json")["pending"]==1)
                    require(not sql(r,"select * from assembly") and
                            sql(r,"select count(*) from attempts")==[(5,)],"ambiguous publish")
                else:
                    wait(lambda:sql(r,"select id from attempts where point='smoke-pace-A' and arm_ok=1"))
                    self.action(r,"pause","-",0)
            rows=sql(r,"select job,state,reason from assembly_jobs order by job")
            pubs=sql(r,"select seq from events where kind='assembly-published'")
            require(len(pubs)==(0 if fault=="commit" else 1),fault+" publication count")
            require(sql(r,"select count(*) from attempts where point='C-export'")==[(1,)],"export replayed")
            tools=sql(r,"select count(*) from events where kind='assembly-tool-end'")[0][0]
            if fault in ["interrupt-before","interrupt-after"]:
                require(tools==4 and len(rows)==1 and rows[0][1]=="published", "unexpected re-sign")
            elif fault!="commit":
                require(len(rows)==2 and rows[0][1]=="failed" and rows[1][1]=="published",
                        "failure must be separate from retry")
            if fault.startswith("interrupt"):
                require(len(sql(r,"select seq from events where kind='role-start' and "
                                  "detail->>'role'='executor'"))==2, "executor restart")
            self.record("assembly-"+fault,jobs=rows,published=len(pubs),helpers=tools)
        with self.run("assembly-pending","metal-fixture",dict(PTM_M31_FAULT="0:copy-C")) as r:
            wait(lambda:(r/"done").exists() and read(r/"status.json")["pending"]==1)
            time.sleep(.45)
            require(sql(r,"select count(*) from assembly_jobs")==[(3,)] and
                    sql(r,"select count(*) from attempts")==[(5,)] and
                    not (r/"assembly").exists(), "fourth automatic signing")
        self.record("assembly-pending",jobs=3,release=0)

    def suspended(self):
        for fault in ("wrong-path","wrong-image","wrong-parent","wrong-birth"):
            with self.run(fault,"metal-fixture",dict(PTM_M31_FAULT="6:"+fault)) as r:
                wait(lambda:sql(r,"select raw from attempts where point='smoke-pace-A' and arm_ok=1"))
                self.action(r,"pause","-",0)
            require(sql(r,"select raw,phase,signal_origin,arm_ok from attempts where id=6")
                    ==[(9,"committed","image.mismatch",0)] and
                    sql(r,"select detail->>'confirmed' from events where attempt=6 and kind='launch'")
                    ==[(0,)] and not (r/"attempts/6/raw/run.json").exists(), "wrong identity ran")
            self.record("suspended-"+fault,controlled_signal=9,recovered=1)

    def visual(self):
        with self.run("real-points","metal-fixture",dict(PTM_METAL_FAULT="6:real-points")) as r:
            wait(lambda:sql(r,"select id from attempts where id=6 and phase='committed'"))
            self.action(r,"pause","-",0)
        require(sql(r,"select reason,arm_ok from attempts where id=6")==[("verified",1)] and
                b"[640.0,400.0]" in (r/"attempts/6/raw/run.json").read_bytes(), "float serialization")
        self.record("real-points",slot=6,exact_numbers=True)
        # A complete negative is terminal. Missing evidence is retriable.
        with self.run("bad-service","metal-fixture",dict(PTM_METAL_FAULT="10:bad-service")) as r:
            wait(lambda:(r/"done").exists())
            require(sql(r,"select raw,reason,result,arm_ok from attempts where id=10")
                    ==[(0,"assertion","功能失败",0)] and
                    read(r/"status.json")["blocked"]==24 and
                    sql(r,"select count(*) from attempts")==[(10,)],"terminal service assertion")
            require(sql(r,"select detail from events where kind='verification-note' and attempt=10")
                    ==[("服务命令发布错误",)], "wrong cause")
        self.record("bad-service",slot=10,negative=1,restarts=0)
        for fault,slot in [("bad-pixel",6),("partial-service",10)]:
            with self.run(fault,"metal-fixture",dict(PTM_METAL_FAULT=f"{slot}:{fault}")) as r:
                wait(lambda:sql(r,f"select reason from attempts where id={slot} and phase='committed'"))
                require(sql(r,f"select reason,arm_ok from attempts where id={slot}")==[("proof.invalid",0)],
                        "invalid visual accepted")
                wait(lambda:sql(r,f"select id from attempts where id>{slot} and arm_ok=1 and "
                                  f"point=(select point from attempts where id={slot})"))
                self.action(r,"pause","-",0)
            self.record(fault,slot=slot,recovered=1)

    def verified(self, r, key, level="safe", scope="all", expect=None):
        archive = self.root/(key+".zip")
        out = self.root/key
        self.cmd("export", r, archive, scope, level)
        m, attempts, pairs, events = unpack(archive,False)
        extract(archive,out)
        require(m["engine_scores"] == 0 and m["protocol"] == 3 and
                m["private"] == (level=="private"), "score or export domain")
        if level == "safe":
            with zipfile.ZipFile(archive) as z:
                require(z.testzip() is None,"crc")
                for name in z.namelist():
                    data=z.read(name)
                    require(not any(key in data for key in
                           (b"/Users/",b"/Volumes/",os.fsencode(r),b'"clock_ino":',b'"clock_dev":'))
                           and not name.endswith((".dylib",".pck",".app",".log.private")),
                           "redaction "+name)
        result=audit(out)
        count=sum(result[t]["final"]["complete_pairs"] for t in ("pace","free"))
        if expect is not None:
            require(count==expect,key+" pair coverage")
        return result, attempts, events

    def packages(self):
        with self.run("retry and publish","metal-fixture",dict(PTM_METAL_FAULT="5:bad-pck")) as r:
            wait(lambda:(r/"attempts/5").exists())
            # Duplicate name and newer timestamp in the wrong place, never an input.
            bait=r/"unused"
            bait.mkdir()
            (bait/"PlumRTS.pck").write_bytes(b"not selected")
            os.utime(bait/"PlumRTS.pck",(time.time()+120,time.time()+120))
            wait(lambda:(r/"done").exists(),120)
            require(read(r/"status.json")["completed"]==34, "retry coverage")
        sealed=r/"assembly"
        app=read(sealed/"manifest.json")
        pck=r/"attempts/6/PlumRTS.pck"
        require(app["export_attempt"]==6 and app["pck_sha256"]==sha(pck) and
                sha(r/"attempts/5/PlumRTS.pck")!=app["pck_sha256"] and
                sql(r,"select raw,arm_ok,ordinal from attempts where point='C-export' order by id")
                ==[(0,0,1),(0,1,2)],"export generation")
        require({f.parent.name for f in (r/"attempts").glob("*/PlumRTS.pck")}=={"5","6"} and
                len(sql(r,"select id from attempts where pid>0 and reaped_ns>0"))==35,
                "loose pack or extra attempts")
        helper=self.bin.parents[2]/"bundle-test"
        def check(target,payload=pck,accepted=True,same=False,programs=self.bin,side="A"):
            proc=subprocess.run([helper,programs,payload,target,"same" if same else "changed"],
                                capture_output=True,env=self.env,timeout=20)
            require(proc.returncode==(0 if accepted else 1) and
                    (accepted or ("refused "+side).encode() in proc.stdout),
                    "bundle check "+str(target)+" "+str(proc.stdout))
        check(sealed)
        real_sha=filemap(sealed)
        for role in "AC":
            old=self.sources/f"PTM-{role}.app/Contents/Resources/PlumRTS.pck"
            current=sealed/role/"PlumRTS.app/Contents/Resources/PlumRTS.pck"
            require(current.read_bytes()==pck.read_bytes() and
                    sum(x!=y for x,y in zip(old.read_bytes(),pck.read_bytes(),strict=True))==4,
                    "same-size old pack")
            require(app[role]["source_image_sha256"]!=app[role]["launch_image_sha256"], "no re-sign")
        self.record("B02",attempts=35,accepted=6,rejected=5,published=1)
        self.decoy(sealed,pck)
        # Isolated counterexamples. Never mutate a source or completed fixture run.
        broken=["A","C","AC","symlink","hardlink","overlay","project","alternate","trailer",
                "half","signature","code","rights","clock","plist","source","source-link"]
        for key in broken:
            target=self.private/("mutation-"+key)
            shutil.copytree(sealed,target)
            check(target)
            one=target/"A/PlumRTS.app"
            folder=one/"Contents"
            exe=folder/"MacOS/PlumRTS"
            lib=folder/"Frameworks/libplum_clock.dylib"
            pack=folder/"Resources/PlumRTS.pck"
            args=self.bin
            if key in ["A","C","AC"]:
                for role in key:
                    appdir=target/role/"PlumRTS.app"
                    entry="Contents/Resources/PlumRTS.pck"
                    (appdir/entry).write_bytes((self.sources/("PTM-"+role+".app")/entry).read_bytes())
                    sign(appdir)
            elif key in ("symlink","hardlink"):
                pack.unlink()
                replica=target/"decoy"
                shutil.copyfile(pck,replica)
                if key=="symlink":
                    pack.symlink_to(replica)
                else:
                    os.link(replica,pack)
            elif key in ("overlay","project","alternate"):
                path={"overlay":"Resources/override.cfg","project":"Resources/project.godot",
                      "alternate":"MacOS/PlumRTS.pck"}[key]
                (folder/path).write_bytes(pck.read_bytes())
            elif key=="trailer":
                with exe.open("ab") as stream:
                    stream.write(pck.read_bytes()+len(pck.read_bytes()).to_bytes(8,"little")+b"GDPC")
            elif key=="half":
                shutil.rmtree(target/"C")
            elif key=="signature":
                f=folder/"_CodeSignature/CodeResources"
                f.write_bytes(f.read_bytes()+b"x")
            elif key=="code":
                # Replace only a disposable application with a different, validly signed native image.
                code=target/"tiny.c"
                code.write_text("int main(void){return 42;}\n")
                subprocess.run(["/usr/bin/clang","-arch","arm64",code,"-o",exe],check=True)
                sign(one)
            elif key=="rights":
                rights=target/"test.plist"
                rights.write_bytes(plistlib.dumps({"org.plumlab.synthetic":True}))
                sign(one,["--entitlements",rights])
            elif key=="clock":
                sign(lib,["--identifier","org.plumlab.synthetic-clock"])
                sign(one)
            elif key=="plist":
                doc=plistlib.loads((folder/"Info.plist").read_bytes())
                doc["CFBundleName"]="not the registered source"
                (folder/"Info.plist").write_bytes(plistlib.dumps(doc))
                sign(one)
            else:
                args=target/"isolated/Contents/MacOS"
                args.mkdir(parents=True)
                shutil.copytree(self.sources,args.parent/"Helpers")
                path=args.parent/"Helpers/PTM-A.app/Contents/MacOS/PlumRTS"
                check(target,programs=args)
                if key=="source":
                    path.write_bytes(exe.read_bytes())
                else:
                    path.unlink()
                    path.symlink_to(exe)
            check(target,accepted=False,programs=args,side="C" if key in ["half","C"] else "A")
        require(real_sha==filemap(sealed) and self.frozen==filemap(self.sources),"source changed")
        self.record("negative-packages",cases=broken,total=len(broken),original_unchanged=True)
        safe,a,events=self.verified(r,"complete-safe",expect=12)
        private,b,_=self.verified(r,"complete-private","private",expect=12)
        require(safe==private and len(a)==len(b)==35,"independent full results")
        self.record("B08",signed_different=True,launches=35,measured=24,pairs=12,live=0)
        self.record("S02",private=12,safe=12,identical=True)
        seq=next(i for i,e in enumerate(events) if e["kind"]=="assembly-published")
        until=(events[seq-1]["wall_ns"]+events[seq]["wall_ns"])//2
        self.verified(r,"before-publication",scope=f"range:0:{until/1e9:.9f}",expect=0)
        require(not (self.root/"before-publication/assembly").exists(),"future assembly leaked")
        self.verified(r,"single",scope="attempt:12",expect=0)
        seq=next(i for i,e in enumerate(events) if e["kind"]=="pair-commit")
        until=(events[seq-1]["wall_ns"]+events[seq]["wall_ns"])//2
        self.verified(r,"before-pair",scope=f"range:0:{until/1e9:.9f}",expect=0)
        self.record("S01",before_publication=0,single=0,earlier=0)
        self.archive_mutations()
        self.drift(r)
        with self.run("same-pack","metal-fixture",dict(PTM_METAL_FAULT="5:same-pack")) as s:
            wait(lambda:sql(s,"select id from attempts where id=6 and phase='committed'"))
            self.action(s,"pause","-",0)
        require(sql(s,"select arm_ok from attempts where id=6")==[(1,)],"same pack invalid")
        check(s/"assembly",s/"attempts/5/PlumRTS.pck",same=True)
        self.record("B04",same_digest=True,export=5,successful_first_window=True)

    def decoy(self, sealed, pck):
        # A direct invocation of the isolated compiled helper with a bait file.
        # This path cannot address an engine, and cannot create a PTM receipt.
        target=sealed/"A/PlumRTS.app/Contents/MacOS/PlumRTS"
        require(sha(target)==read(sealed/"manifest.json")["A"]["launch_image_sha256"] and
                read(sealed/"manifest.json")["fixture"]==1,"synthetic invocation only")
        root=self.private/"isolated decoy"
        work=root/"attempts/1"
        work.mkdir(parents=True)
        env=dict(PATH="/nonexistent",PTM_ID="1",PTM_ROOT=str(root),PTM_POINT="smoke-pace-A",
                 PTM_METAL_FIXTURE="1")
        for key,leaf in zip(("HOME","TMPDIR","XDG_CACHE_HOME","XDG_CONFIG_HOME","XDG_DATA_HOME",
                             "XDG_STATE_HOME","XDG_RUNTIME_DIR"),("home","tmp","cache","config","data",
                              "state","runtime"),strict=True):
            (work/leaf).mkdir()
            env[key]=str(work/leaf)
        env["CFFIXED_USER_HOME"]=env["HOME"]
        (work/"raw").mkdir()
        (work/"PlumRTS.pck").write_bytes(b"decoy")
        args=[x.replace("{attempt}",str(work)) for x in read(self.fixture)["steps"][5]["args"]]
        for change in [["--main-pack","PlumRTS.pck",*args],args[:-1],args[::-1]]:
            proc=subprocess.run([target,*change],env=env,cwd=work,capture_output=True,timeout=12)
            require(proc.returncode==70 and not list((work/"raw").iterdir()),"argument parser")
        subprocess.run([target,*args],env=env,cwd=work,capture_output=True,check=True,timeout=12)
        require((work/"raw/fixture-pack.sha256").read_text()==sha(pck)!=sha(work/"PlumRTS.pck"),
                "loose pack selected")
        self.record("B01",wrong_arguments=3,decoy_ignored=True)

    def archive_mutations(self):
        original=self.root/"complete-safe"
        keys=["assembly_sha","role","export_attempt","clock_sha","launch_sha","pck","argv_sha",
              "publication","export-proof","cross-run","window","missing"]
        for k in keys:
            copy_path=self.root/("forged-"+k)
            shutil.copytree(original,copy_path,copy_function=os.link)
            # Break every hard link before editing the copy. Recompute the outer
            # index on purpose so only the independent inner check can reject it.
            def write(file,data):
                file.unlink()
                file.write_bytes(data)
            if k in keys[:7]:
                f=copy_path/"bindings.csv"
                lines=f.read_text().splitlines()
                n=lines[0].split(",").index(k)
                v=lines[-1].split(",")
                v[n]='"'+("C" if v[n]=='"A"' else "A" if k=="role" else "4" if k=="export_attempt"
                          else "f"*64)+'"'
                lines[-1]=",".join(v)
                write(f,("\n".join(lines)+"\n").encode())
            elif k=="missing":
                (copy_path/"assembly/manifest.json").unlink()
            elif k=="window":
                f=copy_path/"watch/windows/12.jsonl"
                write(f,f.read_bytes().replace(b'"clock_match":1',b'"clock_match":0'))
            elif k=="publication":
                f=copy_path/"assembly/publication.csv"
                header,values=f.read_text().splitlines()
                columns=values.split(",")
                columns[1]='"9000000000000000000"'
                write(f,(header+"\n"+",".join(columns)+"\n").encode())
            elif k=="export-proof":
                f=copy_path/"assembly/export-result.json"
                write(f,f.read_bytes()+b"\n")
            else:
                f=copy_path/"manifest.json"
                write(f,json.dumps(dict(read(f),run_id="other")).encode())
            sums=copy_path/"SHA256SUMS"
            listing="".join(sha(p)+"  "+str(p.relative_to(copy_path))+"\n" for p in copy_path.rglob("*")
                            if p.is_file() and p!=sums)
            write(sums,listing.encode())
            try:
                audit(copy_path)
            except (ValueError,FileNotFoundError):
                continue
            raise AssertionError("forged archive accepted "+k)
        audit(original)
        self.record("I03",mutations=keys,rehashed=len(keys))

    def drift(self, r):
        # Counterfactual readback of an isolated synthetic publication only.
        # Keep the signed files intact, move one aside, then always put it back.
        seal=read(r/"assembly/manifest.json")
        require(seal["fixture"]==1 and (r/"finish").exists(),"only closed fixtures")
        for key,path in [
            ("pck","assembly/A/PlumRTS.app/Contents/Resources/PlumRTS.pck"),
            ("clock","assembly/C/PlumRTS.app/Contents/Frameworks/libplum_clock.dylib"),
            ("image","assembly/C/PlumRTS.app/Contents/MacOS/PlumRTS"),
            ("manifest","assembly/manifest.json"),
            ("receipt","assembly/receipt.json"),
            ("identity","assembly/identity.json"),
            ("export-origin",f"attempts/{seal['export_attempt']}/metal-result.json"),
            ("frame-identity","attempts/12/metal-result.json"),
            ("clock-record","watch/windows/12.jsonl"),
            ("drain","watch/windows/12.drain.json")]:
            file=r/path
            retained=self.private/("retained-"+key)
            before=sha(file)
            file.rename(retained)
            try:
                file.write_bytes(retained.read_bytes()+b"x")
                _,data,_,_=self.archive(r,"changed-"+key)
                eligible=[a for a in data if a["eligible"]=="1" and a["pair_id"]]
                expect=22 if key in ("clock-record","frame-identity","drain") else 0
                require(len(eligible)==expect and all(a["eligible"]=="0" for a in data
                        if a["id"] in ["12","13"]), "invalidated "+key)
                require(sql(r,"select sum(eligible) from attempts where pair_id is not null")==[(24,)],
                        "ledger was edited")
            finally:
                retained.replace(file)
            require(sha(file)==before,"source retention")
        _,attempts,_,_=self.archive(r,"unchanged")
        require(sum(a["eligible"]=="1" and bool(a["pair_id"]) for a in attempts)==24,"restore")
        self.record("I06",changed=10,original_arms=24)

    def complete(self):
        self.previews()
        self.exits()
        self.packages()
        self.gate()
        self.suspended()
        self.visual()
        require(filemap(self.sources)==self.frozen,"changed source")
        self.record("done",synthetic_only=True,live_scores=0)


if __name__=="__main__":
    os.umask(0o077)
    Regression(*(Path(p).resolve() for p in sys.argv[1:])).complete()
