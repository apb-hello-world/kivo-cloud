"""Linux operator tool. Run in the dedicated Compose project, never in Cloud."""
import argparse
import sys
import platform
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.request


def run(*args, timeout=60):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL, text=True, timeout=timeout).strip()


def compose(*args):
    return run("docker","compose",*args,timeout=160)


def persist(path,text):
    tmp=path.with_suffix(".new")
    with tmp.open("w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    fd=os.open(".",os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def manifest(directory=Path('.')):
    raw=(directory/"release.json").read_bytes()
    subprocess.run(["openssl","dgst","-sha256","-verify","release.pub","-signature",str(directory/"release.sig")],
                   input=raw,check=True,stdout=subprocess.DEVNULL,timeout=10)
    data=json.loads(raw)
    if "channel" in data or "platform" in data:
        arch={"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]
        channel=Path("channel").read_text().strip() if Path("channel").exists() else "stable"
        if channel not in ("stable","preview") or data.get("channel")!=channel or data.get("platform")!="linux-"+arch:
            raise ValueError("Channel or architecture mismatch")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",data["version"]) or data["protocol"]!=1 or data["migration"]!="none":
        raise ValueError("Unsupported release")
    import release_feed
    if release_feed.number(data["version"])<=release_feed.number(data["from"]):
        raise ValueError("Expected a newer signed release")
    if "archive" in data and (data["candidate"]!="kivo-cloud:"+data["version"]
                              or data["base"]==data["candidate"]):
        raise ValueError("Unexpected image tag")
    if not data["notes"].isprintable() or len(data["notes"])>320:
        raise ValueError("Invalid notes")
    for item in ("base","candidate"):
        if not re.fullmatch(r"kivo-cloud:[0-9A-Za-z.-]+",data[item]) or not re.fullmatch(
                "sha256:[a-f0-9]{64}",data[item+"Id"]):
            raise ValueError("Invalid image")
    data["release"]=hashlib.sha256(raw).hexdigest()
    return data


def verify(data,which):
    if run("docker","image","inspect","--format","{{.Id}}",data[which])!=data[which+"Id"]:
        raise ValueError("Image ID mismatch")


def notify(data,mode):
    return compose("exec","-T","cloud","python","updates.py",mode,data["version"],data["release"],data["notes"])


def check(data,which):
    for service in ("cloud","backups"):
        cid=compose("ps","-q",service)
        if not cid or run("docker","inspect","--format","{{.Image}} {{.State.Running}}",cid)!=data[which+"Id"]+" true":
            raise RuntimeError("Container identity or readiness mismatch")
    address=compose("port","cloud","8080")
    if not re.fullmatch(r"127\.0\.0\.1:\d+",address):
        raise ValueError("Expected private loopback listener")
    req=urllib.request.Request("http://"+address+"/v1/setup",headers={"X-Kivo-Storage":"1"})
    with urllib.request.urlopen(req,timeout=5) as r:
        status=json.load(r)
    expected=data["from" if which=="base" else "version"]
    if status.get("version")!=expected or status.get("setup")!="configured" or status.get("protocol")!=1:
        raise RuntimeError("Unexpected service")
    # Check the actual backup worker after recreation, not just container startup.
    if compose("exec","-T","backups","python","-c",
               "import os,time,cloud,backups; db=cloud.sqlite3.connect(cloud.DB); p=backups.status(db); print(os.access('/backups',os.W_OK) and p['heartbeat'] and 0<=time.time()-p['heartbeat']<90)")!="True":
        raise RuntimeError("Backup worker unavailable")


def activate(data,which):
    verify(data,which)
    env=Path(".env")
    lines=[line for line in env.read_text().splitlines() if not line.startswith("KIVO_IMAGE=")]
    persist(env,"\n".join(lines+["KIVO_IMAGE="+data[which]])+"\n")
    compose("up","--no-build","--pull","never","-d","--wait","--wait-timeout","55","cloud","backups")
    check(data,which)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["offer","poll","drill","discover","watch","cycle","receive","current"])
    parser.add_argument("--tag")
    opts=parser.parse_args()
    os.chdir(Path(__file__).resolve().parent)
    os.umask(0o077)
    if opts.mode in ("watch","cycle"):
        end=time.monotonic()+54
        while opts.mode=="watch" or time.monotonic()<end:
            subprocess.run([sys.executable,__file__,"poll"],check=True)
            time.sleep(10)
        return
    lock=open(".runner.lock","a")
    try:
        fcntl.flock(lock,fcntl.LOCK_EX if opts.mode=="discover" else fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        if opts.mode!="poll":
            raise SystemExit("Updater busy")
        return
    journal=Path(".transition")
    if journal.exists() and opts.mode in ("current","receive","discover"):
        raise SystemExit("Update recovery pending")
    project=json.loads(compose("config","--format","json"))["name"]
    pointer=Path(".active-release")
    directory=Path(".")
    if pointer.exists():
        name=pointer.read_text()
        if not re.fullmatch(r"cloud-v[0-9]+[.][0-9]+[.][0-9]+(-preview)?",name):
            raise ValueError("Invalid active release")
        directory=Path("incoming")/name
    if opts.mode in ("discover","receive","current") and not journal.exists():
        import release_feed
        state=json.loads(compose("exec","-T","cloud","python","-c",
            "import cloud,updates,time,json; db=cloud.sqlite3.connect(cloud.DB); print(json.dumps([cloud.VERSION,updates.status(db,int(time.time()))]))"))
        version,job=state
        if job and job["phase"] in ("backup","installing"):
            return
        release_feed.number(version)
        if opts.mode=="current":
            print(version)
            return
        channel=Path("channel").read_text().strip() if Path("channel").exists() else "stable"
        if channel not in ("stable","preview"):
            raise ValueError("Unknown channel")
        arch={"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]
        if opts.mode=="receive":
            if not opts.tag or not re.fullmatch(r"cloud-v[0-9]+[.][0-9]+[.][0-9]+(-preview)?",opts.tag):
                raise ValueError("Invalid release tag")
            candidate=Path("incoming")/opts.tag
        else:
            candidate=release_feed.fetch(channel,version,project,"linux-"+arch,Path("release.pub"),Path("incoming"))
        if not candidate:
            return
        data=manifest(candidate)
        if (data["project"] not in (project,"*") or data["from"]!=version or data.get("channel")!=channel
                or data.get("platform")!="linux-"+arch
                or candidate.name!="cloud-v"+data["version"]+("-preview" if channel=="preview" else "")):
            raise ValueError("Unexpected destination")
        if job and job["release"]==data["release"]:
            return
        if job and tuple(map(int,job["target"].split(".")))>=tuple(map(int,data["version"].split("."))):
            raise ValueError("Refusing older or replaced offer")
        verify(data,"base")
        check(data,"base")
        archive=candidate/("cloud-"+data["version"]+".tar.gz")
        release_feed.check_archive(data,archive)
        existing=run("docker","image","ls","--no-trunc","--format","{{.ID}}",data["candidate"])
        if not existing:
            run("docker","image","load","-i",str(archive),timeout=600)
        verify(data,"candidate")
        # If approval races discovery, the server refuses the replacement.
        # Restore the last pointer so its original job can continue.
        prior=pointer.read_text() if pointer.exists() else None
        persist(pointer,candidate.name)
        try:
            print(notify(data,"offer"))
        except Exception:
            if prior is None:
                pointer.unlink()
            else:
                persist(pointer,prior)
            raise
        return
    if opts.mode=="poll" and not pointer.exists() and not Path("release.json").exists() and not journal.exists():
        return
    data=manifest(directory)
    if data["project"] not in (project,"*"):
        raise RuntimeError("Wrong project")
    if journal.exists():
        if journal.read_text()!=data["release"]:
            raise RuntimeError("Interrupted switch requires original manifest")
        activate(data,"base")
        notify(data,"rolled-back")
        journal.unlink()
        print("Recovered interrupted switch")
        return
    if opts.mode=="offer":
        verify(data,"base")
        verify(data,"candidate")
        check(data,"base")
        print(notify(data,"offer"))
        return
    phase=notify(data,"poll")
    # Under the exclusive lock a claimed job without a journal never switched images.
    if phase=="idle" and compose("exec","-T","cloud","python","-c",
            "import cloud,updates,time; db=cloud.sqlite3.connect(cloud.DB); j=updates.status(db,int(time.time())); print(j and j['phase']=='installing' and j['release']=='"+data["release"]+"')")=="True":
        notify(data,"failed")
        print("Interrupted before activation")
        return
    if phase!="installing":
        if phase not in ("available","installed","idle"):
            print(phase)
        return
    try:
        verify(data,"candidate")
        verify(data,"base")
        check(data,"base")
    except Exception:
        notify(data,"failed")
        raise
    persist(journal,data["release"])
    try:
        activate(data,"candidate")
        if opts.mode=="drill":
            raise RuntimeError("Injected readiness failure after actual replacement")
        if notify(data,"installed")!="installed":
            raise RuntimeError("Could not confirm installation")
    except Exception as error:
        print("Reverting:",error,flush=True)
        activate(data,"base")
        if notify(data,"rolled-back")!="rolled-back":
            raise RuntimeError("Rollback needs operator review")
        journal.unlink()
        print("Verified rollback")
        if opts.mode!="drill":
            raise
        return
    journal.unlink()
    print("Verified installation")


if __name__=="__main__":
    main()
