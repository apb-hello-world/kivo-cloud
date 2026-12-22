"""Owner approval and backup barrier. No Docker access in the service."""
import sys
import time
import re
import backups


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS server_update(
        id INTEGER PRIMARY KEY CHECK(id=1), target TEXT, release TEXT, notes TEXT,
        phase TEXT, changed INTEGER, heartbeat INTEGER, previous TEXT)""")


def status(db,now):
    row=db.execute("SELECT target,release,notes,phase,changed,heartbeat FROM server_update").fetchone()
    if row:
        target,release,notes,phase,changed,heartbeat=row
        return dict(target=target,release=release,notes=notes,phase=phase,changed=changed,
                    online=0<=now-heartbeat<180,
                    backupVerified=bool(phase=="backup" and db.execute(
                        "SELECT latest IS NOT NULL AND latest IS NOT previous FROM server_backup,server_update").fetchone()[0]))


def permitted(db,body,now):
    import cloud
    job=status(db,now)
    plan=backups.status(db)
    return (job and job["online"] and job["phase"] in ("available","failed","rolled-back")
            and job["release"]==body.get("target") and plan and not plan["started"]
            and not plan["requested"] and not set(cloud.maintenance(db,now,cloud.health(db),plan)["issues"])
            .intersection({"space","offline","disabled","busy"}))


def queue(db,now):
    db.execute("UPDATE server_backup SET requested=1")
    db.execute("""UPDATE server_update SET phase='backup',changed=?,
                  previous=(SELECT latest FROM server_backup)""",(now,))


def command(db,mode,target,release,notes,now):
    import cloud
    db.execute("BEGIN IMMEDIATE")
    job=status(db,now)
    if mode=="offer":
        if not re.fullmatch(r"[0-9a-f]{64}",release) or not re.fullmatch(r"\d+\.\d+\.\d+",target):
            raise ValueError("Invalid release")
        if tuple(map(int,target.split(".")))<=tuple(map(int,cloud.VERSION.split("."))):
            raise ValueError("Expected newer patch")
        if job and job["phase"] in ("backup","installing"):
            raise ValueError("Operation active")
        db.execute("INSERT OR REPLACE INTO server_update VALUES(1,?,?,?,'available',?,?,NULL)",
                   (target,release,notes,now,now))
        return "available"
    if not job or job["release"]!=release or job["target"]!=target:
        return "idle"
    phase=job["phase"]
    if mode=="poll":
        if now-job["changed"]>900 and phase=="backup":
            phase="failed"
        elif phase=="backup":
            plan=backups.status(db)
            if not (plan["started"] or plan["requested"]):
                latest,previous=db.execute("SELECT latest,previous FROM server_backup,server_update").fetchone()
                issues=cloud.maintenance(db,now,cloud.health(db),plan)["issues"]
                phase="installing" if latest and latest!=previous and not issues else "failed"
        elif phase=="installing":
            return "idle"
    elif mode in ("failed","rolled-back","installed"):
        if mode=="installed" and cloud.VERSION!=target:
            raise ValueError("Unexpected build")
        phase=mode
    else:
        raise ValueError("Unsupported command")
    db.execute("""UPDATE server_update SET heartbeat=?,changed=CASE WHEN phase=? THEN changed ELSE ? END,
                  phase=?""",(now,phase,now,phase))
    return phase


if __name__=="__main__":
    import cloud
    with cloud.database() as db:
        result=command(db,*sys.argv[1:],int(time.time()))
    print(result)
