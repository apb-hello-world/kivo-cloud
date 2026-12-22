"""Run with disposable data only."""
import os
from pathlib import Path
import tempfile
import time
import pyotp
import cloud
import backups
import updates
import factors
from cryptography.exceptions import InvalidTag


def test():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        cloud.DB=str(root/"source.db")
        os.environ.pop("KIVO_MFA_KEY_FILE",None)
        os.environ["KIVO_BACKUPS"]="1"
        cloud.initialize()
        with cloud.database() as db:
            now=int(time.time())
            plan=dict(verified=now,heartbeat=now,started=None,requested=0,failed=None,copies=1)
            def issues(free=10**10,**extra):
                return cloud.maintenance(db,now,{"free":free},{**plan,**extra})["issues"]
            assert not issues()
            assert issues(1,verified=now-901,heartbeat=now-121)==["space","offline","fresh"]
            assert issues(requested=1)==["busy"] and issues(failed=now)==["failed"]
            assert issues(copies=0)==["fresh"]
            os.environ["KIVO_SERVER_NAME"]="Test Cloud"
            assert cloud.server_name()=="Test Cloud"
            os.environ["KIVO_SERVER_NAME"]="bad\nname"
            assert not cloud.server_name()
            print("PASS maintenance preflight and server name")
        out=root/"archives"
        out.mkdir()
        now=int(time.time())
        with cloud.database() as db:
            db.execute("INSERT INTO accounts VALUES ('test', 10000000)")
            db.execute("INSERT INTO credentials VALUES ('session','test','desktop',NULL)")
            secret=factors.begin(db,"test","session",now)["secret"]
            assert not factors.verify(db,"test",{"factor":pyotp.TOTP(secret).at(now)},now,"session")
            factors.issue(db,"test")
            data=os.urandom(1300000)
            db.execute("INSERT INTO blobs VALUES ('test','home','','abc','tag',?)",(data,))
            assert not backups.configure(db,dict(action="backup-policy",hours=1,keep=0),now)
            assert backups.configure(db,dict(action="backup-policy",hours=6,keep=2),now)
        backups.tick(out)
        backups.tick(out)
        assert len(list(out.iterdir()))==1
        now=int(time.time())
        with cloud.database() as db:
            assert updates.command(db,"offer","49.3.1","a"*64,"Test",now)=="available"
        with cloud.database() as db:
            assert not updates.permitted(db,{"target":"b"*64},now)
            assert updates.permitted(db,{"target":"a"*64},now)
            updates.queue(db,now)
        with cloud.database() as db:
            assert updates.command(db,"poll","49.3.1","a"*64,"Test",now)=="backup"
        backups.tick(out)
        with cloud.database() as db:
            assert updates.command(db,"poll","49.3.1","a"*64,"Test",int(time.time()))=="installing"
        with cloud.database() as db:
            assert updates.command(db,"poll","49.3.1","a"*64,"Test",now)=="idle"
        print("PASS exact release, fresh backup barrier and no repeated switch")
        extra=out/"unrelated.kcb"
        extra.write_bytes(b"test")
        for _ in range(2):
            with cloud.database() as db:
                db.execute("UPDATE server_backup SET verified=?",(now-70,))
                assert backups.configure(db,dict(action="backup-now"),now)
                assert not backups.configure(db,dict(action="backup-now"),now)
            backups.tick(out)
        copies=sorted(out.glob("kivo-*.kcb"))
        assert len(copies)==2 and extra.read_bytes()==b"test"
        archive=copies[-1]
        key=backups.keyfile()
        assert data[:64] not in archive.read_bytes()
        assert backups.restore(archive,key)==(1,1,1)
        bad=root/"bad.kcb"
        bad.write_bytes(archive.read_bytes()[:-1])
        wrong=root/"wrong"
        wrong.write_bytes(backups.base64.b64encode(os.urandom(32)))
        target=root/"restored"
        for a,k in ((bad,key),(archive,wrong)):
            try:
                backups.restore(a,k,target)
                raise AssertionError("Invalid backup accepted")
            except InvalidTag:
                assert not target.exists()
        with cloud.database() as db:
            db.execute("UPDATE server_backup SET requested=1")
        try:
            backups.tick(root/"missing")
            raise AssertionError("No output directory")
        except FileNotFoundError:
            with cloud.database() as db:
                assert backups.status(db)["failed"]
        assert backups.restore(archive,key,target)==(1,1,1)
        try:
            backups.restore(archive,key,target)
            raise AssertionError("Overwrote destination")
        except FileExistsError:
            pass
        archive.unlink()
        assert copies[0].exists()
        backups.tick(out)
        with cloud.database() as db:
            assert not backups.status(db)["verified"] and backups.status(db)["failed"]
        cloud.DB=str(target/"cloud48.db")
        cloud.initialize()
        with cloud.database() as db:
            assert not updates.status(db,now)
            assert db.execute("SELECT data FROM blobs").fetchone()==(data,)
            assert not db.execute("SELECT 1 FROM credentials").fetchone()
            assert not db.execute("SELECT 1 FROM backup_codes").fetchone()
            assert not factors.verify(db,"test",{"factor":pyotp.TOTP(secret).at(now+60)},now+60)
        print("PASS schedule, retention, failure, tamper, wrong key, no overwrite, restored MFA and blob")


if __name__=="__main__":
    test()
