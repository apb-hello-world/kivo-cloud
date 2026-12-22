"""Authenticator enrollment and verification inside the caller's write transaction."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets

from cryptography.fernet import Fernet, InvalidToken
import pyotp


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS authenticators (
            owner TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            seed BLOB NOT NULL, last_step INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS backup_codes (
            owner TEXT REFERENCES authenticators(owner) ON DELETE CASCADE,
            verifier TEXT NOT NULL, PRIMARY KEY(owner,verifier)
        );
        CREATE TABLE IF NOT EXISTS pending_authenticator (
            owner TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            credential TEXT REFERENCES credentials(digest) ON DELETE CASCADE,
            seed BLOB NOT NULL, expires INTEGER NOT NULL
        );
    """)
    # An operator can mount a separate key file. Never replace a missing key
    # when a restored database already contains enrolled authenticators.
    path = key_path(db)
    if not path.exists() and not os.getenv("KIVO_MFA_KEY_FILE") and not db.execute(
            "SELECT 1 FROM authenticators UNION ALL SELECT 1 FROM pending_authenticator").fetchone():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(Fernet.generate_key())
    box = Fernet(path.read_bytes().strip())
    for owner, seed in db.execute("SELECT owner, seed FROM authenticators"):
        unwrap(box, owner, seed)


def key_path(db):
    return Path(os.getenv("KIVO_MFA_KEY_FILE") or db.execute("PRAGMA database_list").fetchone()[2]+".mfa-key")


def cipher(db):
    return Fernet(key_path(db).read_bytes().strip())


def unwrap(box, owner, value):
    account, secret = json.loads(box.decrypt(value))
    if account != owner:
        raise InvalidToken
    return secret


def enabled(db, owner):
    return bool(db.execute("SELECT 1 FROM authenticators WHERE owner=?", (owner,)).fetchone())


def status(db, owner):
    count = db.execute("SELECT count(*) FROM backup_codes WHERE owner=?", (owner,)).fetchone()[0]
    return dict(enabled=enabled(db, owner), remaining=count)


def issue(db, owner):
    codes = [secrets.token_hex(10).upper() for _ in range(10)]
    db.execute("DELETE FROM backup_codes WHERE owner=?", (owner,))
    db.executemany("INSERT INTO backup_codes VALUES (?,?)",
                   [(owner, hashlib.sha256(code.encode()).hexdigest()) for code in codes])
    return dict(codes=["-".join(code[i:i+4] for i in range(0,20,4)) for code in codes])


def begin(db, owner, token, now):
    secret = pyotp.random_base32()
    seed = cipher(db).encrypt(json.dumps([owner,secret]).encode())
    db.execute("DELETE FROM pending_authenticator WHERE expires<=?", (now,))
    db.execute("INSERT OR REPLACE INTO pending_authenticator VALUES (?,?,?,?)",
               (owner,token,seed,now+600))
    return dict(secret=secret)


def verify(db, owner, body, now, enrollment=None):
    """Return an HTTP error status or zero. Never accept a time step twice."""
    if enrollment is None:
        row = db.execute("SELECT seed,last_step FROM authenticators WHERE owner=?", (owner,)).fetchone()
        if not row:
            return 0
    else:
        row = db.execute("SELECT seed,-1 FROM pending_authenticator WHERE owner=? AND credential=? AND expires>?",
                         (owner,enrollment,now)).fetchone()
        if not row or enabled(db, owner):
            return 410
    if "factor" not in body:
        return 428
    bucket = "factor/"+owner
    db.execute("DELETE FROM throttle WHERE name=? AND until<=?", (bucket,now))
    db.execute("""INSERT INTO throttle VALUES (?,?,1)
                  ON CONFLICT(name) DO UPDATE SET attempts=attempts+1""", (bucket,now+300))
    if db.execute("SELECT attempts FROM throttle WHERE name=?", (bucket,)).fetchone()[0]>5:
        return 429
    value = body["factor"]
    if not isinstance(value,str) or len(value)>64 or not value.isascii():
        return 422
    code = re.sub(r"[ -]", "", value).upper()
    if enrollment is None and re.fullmatch("[A-F0-9]{20}",code):
        if not db.execute("DELETE FROM backup_codes WHERE owner=? AND verifier=?",
                          (owner,hashlib.sha256(code.encode()).hexdigest())).rowcount:
            return 422
    elif re.fullmatch("[0-9]{6}",code):
        otp = pyotp.TOTP(unwrap(cipher(db),owner,row[0]))
        step = now//30
        accepted = next((i for i in (step,step-1,step+1)
                         if i>row[1] and secrets.compare_digest(otp.at(i*30),code)), None)
        if accepted is None:
            return 422
        if enrollment is None:
            db.execute("UPDATE authenticators SET last_step=? WHERE owner=?", (accepted,owner))
        else:
            db.execute("INSERT INTO authenticators VALUES (?,?,?)", (owner,row[0],accepted))
            db.execute("DELETE FROM pending_authenticator WHERE owner=?", (owner,))
    else:
        return 422
    db.execute("DELETE FROM throttle WHERE name=?", (bucket,))
    return 0
