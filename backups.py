"""Offline recovery and scheduled encrypted Cloud backups. Never serve archive bytes over HTTP."""
import argparse
import base64
import contextlib
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import factors

MAGIC = b"KIVO-CLOUD-1\n"
BLOCK = 1024 * 1024


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS server_backup (
        id INTEGER PRIMARY KEY CHECK(id=1), hours INTEGER DEFAULT 24, keep INTEGER DEFAULT 7,
        requested INTEGER DEFAULT 0, started INTEGER, verified INTEGER, failed INTEGER,
        size INTEGER, heartbeat INTEGER, key_id TEXT, copies INTEGER DEFAULT 0)""")
    if "latest" not in {row[1] for row in db.execute("PRAGMA table_info(server_backup)")}:
        db.execute("ALTER TABLE server_backup ADD COLUMN latest TEXT")
    db.execute("INSERT OR IGNORE INTO server_backup(id) VALUES(1)")


def status(db):
    if os.getenv("KIVO_BACKUPS") != "1":
        return None
    fields = "hours,keep,requested,started,verified,failed,size,heartbeat,copies"
    return dict(zip(fields.split(","), db.execute("SELECT "+fields+" FROM server_backup").fetchone()))


def configure(db, body, now):
    if not status(db):
        return False
    if body["action"] == "backup-now":
        return bool(db.execute("""UPDATE server_backup SET requested=1
            WHERE requested=0 AND started IS NULL AND coalesce(verified,0)<=?""", (now-60,)).rowcount)
    hours, keep = body.get("hours"), body.get("keep")
    if type(hours) is not int or hours not in (0, 6, 12, 24, 168) or type(keep) is not int or not 1<=keep<=90:
        return False
    db.execute("UPDATE server_backup SET hours=?,keep=?", (hours,keep))
    return True


def keyfile():
    import cloud
    return Path(cloud.DB+".backup-key")


def load_key(path):
    raw = base64.b64decode(path.read_bytes().strip(), validate=True)
    if len(raw)!=32:
        raise ValueError("Invalid server backup key")
    return raw


def server_key(db):
    path = keyfile()
    prior = db.execute("SELECT key_id FROM server_backup").fetchone()[0]
    if not prior and not path.exists():
        with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600),"wb") as f:
            f.write(base64.b64encode(secrets.token_bytes(32))+b"\n")
            f.flush()
            os.fsync(f.fileno())
    key = load_key(path)
    kid = hashlib.sha256(key).hexdigest()[:24]
    if prior and kid!=prior:
        raise ValueError("Server backup key changed")
    db.execute("UPDATE server_backup SET key_id=?", (kid,))
    return key, kid


def check(path, mfa):
    box = Fernet(mfa)
    with contextlib.closing(sqlite3.connect(path)) as db:
        if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)] or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Invalid database")
        if not db.execute("SELECT 1 FROM auth_setup").fetchone():
            raise ValueError("Missing account setup")
        for owner, seed in db.execute("SELECT owner,seed FROM authenticators"):
            factors.unwrap(box,owner,seed)
        return tuple(db.execute("SELECT count(*) FROM "+table).fetchone()[0]
                     for table in ("accounts","authenticators","blobs"))


def encrypt(path, mfa, key, output):
    if len(mfa)!=44 or path.stat().st_size >= 60*1024**3:
        raise ValueError("Unsupported backup size or key")
    nonce = secrets.token_bytes(12)
    enc = Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(MAGIC)
    output.write(MAGIC+nonce+enc.update(mfa))
    with path.open("rb") as src:
        for chunk in iter(lambda:src.read(BLOCK),b""):
            output.write(enc.update(chunk))
    output.write(enc.finalize()+enc.tag)
    output.flush()
    os.fsync(output.fileno())


def unpack(archive, key, path):
    # Keep unverified output in a private staging directory. Never open it
    # as SQLite or publish any files until the authentication tag verifies.
    with archive.open("rb") as src, path.open("xb") as dst:
        if src.read(len(MAGIC))!=MAGIC:
            raise ValueError("Unknown archive")
        nonce = src.read(12)
        start = src.tell()
        left = src.seek(-16,2)-start
        if not 44 < left <= 60*1024**3+44:
            raise ValueError("Invalid archive size")
        dec = Cipher(algorithms.AES(key),modes.GCM(nonce,src.read(16))).decryptor()
        dec.authenticate_additional_data(MAGIC)
        src.seek(start)
        mfa = dec.update(src.read(44))
        left -= 44
        while left:
            chunk = src.read(min(BLOCK,left))
            if not chunk:
                raise ValueError("Truncated archive")
            dst.write(dec.update(chunk))
            left -= len(chunk)
        dst.write(dec.finalize())
        dst.flush()
        os.fsync(dst.fileno())
    return mfa, check(path,mfa)


def matches(folder,kid):
    return sorted(p for p in folder.iterdir() if re.fullmatch(
        rf"kivo-{kid}-[0-9]{{19}}-[a-f0-9]{{8}}\.kcb",p.name) and not p.is_symlink() and p.is_file())


def backup(folder,keep):
    import cloud
    with cloud.database() as db:
        key,kid = server_key(db)
        mfa = factors.key_path(db).read_bytes().strip()
    with tempfile.TemporaryDirectory(dir=Path(cloud.DB).parent) as tmp:
        path = Path(tmp)/"copy.db"
        with cloud.database() as source, contextlib.closing(sqlite3.connect(path)) as dest:
            source.backup(dest,pages=256)
        counts = check(path,mfa)
        name = f"kivo-{kid}-{time.time_ns():019d}-{secrets.token_hex(4)}.kcb"
        final = folder/name
        with tempfile.TemporaryDirectory(dir=folder) as work:
            part = Path(work)/"pending"
            with part.open("xb") as stream:
                encrypt(path,mfa,key,stream)
            path.unlink()
            if unpack(part,key,path)!=(mfa,counts):
                raise ValueError("Verification mismatch")
            part.rename(final)
        if os.name=="posix":
            fd=os.open(folder,os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        copies = matches(folder,kid)
        if final not in copies or final in copies[:-keep]:
            raise ValueError("Check server clock")
        for old in copies[:-keep]:
            old.unlink()
        return final.stat().st_size, min(len(copies),keep), name


def tick(folder):
    import cloud
    now = int(time.time())
    with cloud.database() as db:
        kid,verified,size,latest = db.execute("SELECT key_id,verified,size,latest FROM server_backup").fetchone()
    # File operations, including a potentially slow NAS, stay outside the writer lock.
    missing=False
    if verified and kid:
        try:
            copies=matches(folder,kid)
            missing=(not copies or (latest and copies[-1].name!=latest) or copies[-1].stat().st_size!=size or
                     hashlib.sha256(load_key(keyfile())).hexdigest()[:24]!=kid)
        except (ValueError,OSError):
            missing=True
    with cloud.database() as db:
        db.execute("BEGIN IMMEDIATE")
        if missing:
            db.execute("UPDATE server_backup SET verified=NULL,failed=coalesce(failed,?),copies=0",(now,))
        state = status(db)
        if not state:
            raise RuntimeError("Backups disabled")
        db.execute("UPDATE server_backup SET heartbeat=?", (now,))
        if not state["requested"] and not (state["hours"] and
                now >= (state["verified"] or 0)+state["hours"]*3600 and
                now >= (state["failed"] or 0)+3600 and
                db.execute("SELECT 1 FROM accounts").fetchone()):
            return
        db.execute("UPDATE server_backup SET started=?,requested=0", (now,))
    try:
        size,count,name = backup(folder,state["keep"])
    except Exception:
        with cloud.database() as db:
            db.execute("UPDATE server_backup SET started=NULL, failed=?", (int(time.time()),))
        raise
    with cloud.database() as db:
        db.execute("UPDATE server_backup SET started=NULL,verified=?,failed=NULL,size=?,copies=?,latest=?",
                   (int(time.time()),size,count,name))


def restore(archive,key_path,target=None):
    if target and (target.exists() or target.is_symlink()):
        raise FileExistsError("Choose a new recovery directory")
    with tempfile.TemporaryDirectory(dir=target.parent if target else os.getenv("KIVO_VERIFY_DIR", str(Path(key_path).parent))) as tmp:
        root = Path(tmp)
        path = root/"cloud48.db"
        mfa,counts = unpack(archive,load_key(key_path),path)
        if target:
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("PRAGMA foreign_keys=ON")
                # Never reactivate old sign-ins, invitations or used MFA codes.
                for table in ("credentials","challenges","signups","backup_codes","snapshot_status","server_backup"):
                    db.execute("DELETE FROM "+table)
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='server_update'").fetchone():
                    db.execute("DELETE FROM server_update")
                initialize(db)
                db.execute("UPDATE server_backup SET hours=0")
            (root/"cloud48.db.mfa-key").write_bytes(mfa)
            if check(path,mfa)!=counts:
                raise ValueError("Recovery mismatch")
            root.rename(target)
        return counts


def main():
    import cloud
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=["worker","verify","restore"])
    parser.add_argument("archive",nargs="?",type=Path)
    parser.add_argument("--key",type=Path,default=keyfile())
    parser.add_argument("--into",type=Path)
    args = parser.parse_args()
    if args.mode=="worker":
        import fcntl
        with open(cloud.DB+".backup-lock","a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with cloud.database() as db:
                db.execute("UPDATE server_backup SET started=NULL WHERE id=1")
            while True:
                try:
                    tick(Path("/backups"))
                except Exception as error:
                    print("Server backup failed:",type(error).__name__,flush=True)
                time.sleep(20)
    elif args.archive and (args.mode=="restore")==bool(args.into):
        counts=restore(args.archive,args.key,args.into)
        print("Verified accounts, authenticators, encrypted objects:",*counts)
    else:
        parser.error("Provide an archive and use --into NEW_DIRECTORY only for restore")


if __name__=="__main__":
    main()
