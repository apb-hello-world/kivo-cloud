"""Kivo Cloud 48. Encrypted objects and account-scoped device access."""
import argparse
import hashlib
import factors
import backups
import updates
import json
import os
import re
import secrets
import sqlite3
import shutil
import tempfile
import subprocess
import time
from contextlib import contextmanager
from http import HTTPStatus

DB = os.environ.get("KIVO_DB", "/data/cloud48.db")
UID = r"[0-9a-f-]{36}"
ROUTE = re.compile(
    r"/v1/([a-z0-9-]{1,48})/((?:generation-[a-f0-9]{32}/)?)"
    rf"(kivo-sync-31\.vault|previous-{UID}\.header|{UID}\.(?:replica|asset)"
    r"|[a-f0-9]{32}\.(?:answer|request))?"
)
LIMITS = {"vault": 65536, "header": 65536, "replica": 64 << 20,
          "asset": (128 << 20) + 28, "request": 2048, "answer": 384}
MAX_ITEMS = 20000


@contextmanager
def database():
    db = sqlite3.connect(DB, timeout=10)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with database() as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='objects'").fetchone():
            raise RuntimeError("Use a fresh database, never the pilot database")
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, quota INTEGER NOT NULL CHECK(quota>0)
            );
            CREATE TABLE IF NOT EXISTS credentials (
                digest TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(id),
                device TEXT NOT NULL, expires INTEGER, UNIQUE(owner, device)
            );
            CREATE TABLE IF NOT EXISTS managers (
                credential TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS recovery_records (
                owner TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, record TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revoked (
                digest TEXT PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS remember_revoked BEFORE DELETE ON credentials
                WHEN OLD.expires IS NULL BEGIN
                DELETE FROM revoked WHERE expires<=unixepoch();
                INSERT OR REPLACE INTO revoked VALUES (OLD.digest,OLD.owner,unixepoch()+2592000);
            END;
            CREATE TABLE IF NOT EXISTS activity (
                credential TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE, seen INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_setup (
                id INTEGER PRIMARY KEY CHECK(id=1), setup TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS identities (
                username TEXT PRIMARY KEY, owner TEXT UNIQUE NOT NULL REFERENCES accounts(id),
                record TEXT NOT NULL, wrapped TEXT NOT NULL, vault TEXT NOT NULL, admin INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                credential TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER NOT NULL, owner TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                happened INTEGER NOT NULL, kind TEXT NOT NULL, device TEXT NOT NULL, PRIMARY KEY(owner,id)
            );
            CREATE TABLE IF NOT EXISTS platforms (
                credential TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE, os TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshot_status (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), verified INTEGER, bytes INTEGER, failed INTEGER
            );
            CREATE TABLE IF NOT EXISTS owner_claims (
                credential TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE,
                expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS suspended (
                owner TEXT PRIMARY KEY REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS proprietor (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner TEXT UNIQUE REFERENCES accounts(id)
            );
            INSERT OR IGNORE INTO proprietor
                SELECT 1,owner FROM identities WHERE admin=1 AND (SELECT COUNT(*) FROM identities WHERE admin=1)=1;
            CREATE TABLE IF NOT EXISTS signups (
                digest TEXT PRIMARY KEY, expires INTEGER NOT NULL, admin INTEGER NOT NULL, quota INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS challenges (
                id TEXT PRIMARY KEY, username TEXT NOT NULL, state TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS throttle (
                name TEXT PRIMARY KEY, until INTEGER NOT NULL, attempts INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS blobs (
                owner TEXT NOT NULL REFERENCES accounts(id), vault TEXT NOT NULL,
                folder TEXT NOT NULL, name TEXT NOT NULL, tag TEXT NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY(owner,vault,folder,name)
            );
        """)

        factors.initialize(db)
        backups.initialize(db)
        updates.initialize(db)
        if not db.execute("SELECT 1 FROM auth_setup").fetchone():
            db.execute("INSERT OR IGNORE INTO auth_setup VALUES (1,?)", (opaque("createSetup"),))


def digest(value):
    return hashlib.sha256(value).hexdigest()


def invite(db, owner, device):
    secret = secrets.token_urlsafe(32)
    db.execute("DELETE FROM credentials WHERE expires<=?", (int(time.time()),))
    db.execute("INSERT INTO credentials VALUES (?,?,?,?)",
               (digest(secret.encode()), owner, device, int(time.time()) + 900))
    return secret


def login(db, token):
    row = db.execute("""SELECT owner,device,quota FROM credentials JOIN accounts
                        ON owner=id WHERE digest=? AND expires IS NULL AND owner NOT IN (SELECT owner FROM suspended)""", (token,)).fetchone()
    if row and db.in_transaction:
        now = int(time.time())
        seen = db.execute("SELECT seen FROM activity WHERE credential=?", (token,)).fetchone()
        if not seen or now-seen[0] >= 300:
            db.execute("INSERT OR REPLACE INTO activity VALUES (?,?)", (token, now))
    return row


def response(status, body=b"", tag=None, size=None):
    mime = "application/octet-stream"
    if not isinstance(body, bytes):
        body = json.dumps(body, separators=(",", ":")).encode()
        mime = "application/json"
    headers = [("Cache-Control", "no-store"), ("Content-Type", mime),
               ("Content-Length", str(len(body) if size is None else size)),
               ("X-Content-Type-Options", "nosniff")]
    if tag:
        headers.append(("ETag", tag))
    return status, headers, body



def opaque(method, **params):
    result = subprocess.run(["node", os.path.join(os.path.dirname(__file__), "auth.cjs")],
                            input=json.dumps(dict(method=method, params=params)), text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8)
    if result.returncode:
        raise ValueError("Invalid authentication message")
    return json.loads(result.stdout)


def valid_proof(db, key, state, body):
    try:
        opaque("finishLogin", serverLoginState=state[0], finishLoginRequest=body.get("proof"))
    except ValueError:
        db.execute("DELETE FROM challenges WHERE id=?", (key,))
        return False
    return True


def account_session(db, token):
    return db.execute("SELECT 1 FROM sessions WHERE credential=?", (token,)).fetchone() is not None


def admin_session(db, token):
    return db.execute("""SELECT 1 FROM sessions JOIN credentials ON credential=digest
        JOIN identities USING(owner) WHERE credential=? AND admin=1 AND owner NOT IN (SELECT owner FROM suspended)""", (token,)).fetchone() is not None


def issue_signup(db, admin=False, quota=8192):
    now = int(time.time())
    db.execute("DELETE FROM signups WHERE expires<=?", (now,))
    if admin and (db.execute("SELECT 1 FROM identities WHERE admin=1").fetchone()
                  or db.execute("SELECT 1 FROM owner_claims WHERE expires>?", (now,)).fetchone()):
        raise ValueError("Owner already configured or reserved")
    if admin:
        db.execute("DELETE FROM signups WHERE admin=1")
    secret = secrets.token_urlsafe(32)
    expires = now + (1800 if admin else 86400)
    db.execute("INSERT INTO signups VALUES (?,?,?,?)",
               (digest(secret.encode()), expires, int(admin), quota << 20))
    return dict(invitation=secret, expires=expires)


VERSION = os.getenv("KIVO_BUILD_VERSION","49.3")


def setup_state(db):
    if db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
        return "configured"
    if db.execute("SELECT 1 FROM signups WHERE admin=1 AND expires>?", (int(time.time()),)).fetchone():
        return "ready"
    return "inactive"


def prepare_setup():
    # Only the container entrypoint issues a setup credential. No HTTP request
    # can create, fetch or rotate it. Existing accounts always take precedence.
    if os.environ.get("KIVO_FIRST_RUN") != "1":
        return
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        if setup_state(db) == "configured":
            return
        invitation = issue_signup(db, admin=True)
        with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(DB))) as folder:
            path = os.path.join(folder, "setup")
            with open(path, "x", encoding="ascii") as out:
                out.write(invitation["invitation"] + "\n")
            os.chmod(path, 0o600)
            os.replace(path, DB + ".setup")


def event(db, owner, kind, token=None):
    row = db.execute("SELECT device FROM credentials WHERE digest=? AND owner=?", (token, owner)).fetchone()
    db.execute("""INSERT INTO security_events SELECT coalesce(max(id),0)+1,?,?,?,?
                  FROM security_events WHERE owner=?""", (owner, int(time.time()), kind, row[0] if row else "", owner))
    db.execute("""DELETE FROM security_events WHERE owner=? AND id IN
                  (SELECT id FROM security_events WHERE owner=? ORDER BY id DESC LIMIT -1 OFFSET 50)""", (owner, owner))


def verify_factor(db, owner, body, now, enrollment=None):
    error = factors.verify(db, owner, body, now, enrollment=enrollment)
    if not error and len(re.sub("[ -]", "", str(body.get("factor", "")))) == 20 and factors.enabled(db, owner):
        event(db, owner, "code")
    return error


def snapshot():
    """Keep one verified local database copy. Never include the external MFA key."""
    folder = os.path.dirname(os.path.abspath(DB))
    try:
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            path = os.path.join(tmp, "snapshot.db")
            with database() as source:
                dest = sqlite3.connect(path)
                try:
                    source.backup(dest, pages=128)
                    if dest.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or dest.execute("PRAGMA foreign_key_check").fetchone():
                        raise RuntimeError("Snapshot verification failed")
                finally:
                    dest.close()
            os.chmod(path, 0o600)
            os.replace(path, DB + ".snapshot")
            with database() as db:
                db.execute("INSERT OR REPLACE INTO snapshot_status VALUES (1,?,?,NULL)",
                           (int(time.time()), os.path.getsize(DB + ".snapshot")))
    except Exception:
        with database() as db:
            db.execute("""INSERT INTO snapshot_status(singleton,failed) VALUES (1,?)
                          ON CONFLICT(singleton) DO UPDATE SET failed=excluded.failed""", (int(time.time()),))
        raise


def server_name():
    name = os.getenv("KIVO_SERVER_NAME", "").strip()
    return name if name.isprintable() and len(name)<=48 else ""


def maintenance(db, now, disk, plan):
    # Fast checks only. Never open NAS files or scan blob contents under
    # the request transaction. The separate backup worker verifies archives.
    size = db.execute("PRAGMA page_size").fetchone()[0] * db.execute("PRAGMA page_count").fetchone()[0]
    count = db.execute("SELECT count(*) FROM credentials WHERE expires IS NULL").fetchone()[0]
    issues = []
    if disk["free"] < max(1024**3, 2*size):
        issues.append("space")
    if not plan:
        issues.append("disabled")
    else:
        if not plan["heartbeat"] or not 0 <= now-plan["heartbeat"] <= 120:
            issues.append("offline")
        if plan["started"] or plan["requested"]:
            issues.append("busy")
        elif plan["failed"]:
            issues.append("failed")
        elif not plan["copies"] or not plan["verified"] or not 0 <= now-plan["verified"] <= 900:
            issues.append("fresh")
    return dict(databaseBytes=size, deviceCount=count, issues=issues)


def health(db):
    disk = shutil.disk_usage(os.path.dirname(os.path.abspath(DB)))
    row = db.execute("SELECT verified,bytes,failed FROM snapshot_status").fetchone()
    try:
        present = bool(row and row[1] == os.path.getsize(DB + ".snapshot"))
    except OSError:
        present = False
    return dict(free=disk.free, total=disk.total, backup=row[0] if present else None,
                failed=bool(row and row[2]), protocol=1)


def change_account(db, path, token, body, name, identity, setup, now):
    # Separate proof namespace. A recovery proof can only replace credentials.
    mode = body.get("mode")
    target = body.get("target", name)
    if mode not in ("edit", "reset", "rotate", "others", "enable", "enroll", "regenerate", "disable") or not isinstance(target, str) or not re.fullmatch(
            "[a-z0-9][a-z0-9._-]{2,47}", target) or (mode != "edit" and target != name):
        return response(400)
    owner = identity[0] if identity else ""
    recovery = db.execute("SELECT record FROM recovery_records WHERE owner=?", (owner,)).fetchone()
    is_reset = mode == "reset"
    if is_reset and token:
        return response(400)
    if not is_reset:
        current = login(db, token)
        if not current or current[0] != owner or not account_session(db, token):
            return response(403)
    identifier = "recovery/" + name if is_reset else name
    record = (recovery[0] if recovery else None) if is_reset else (identity[1] if identity else None)
    scope = "change:" + digest(json.dumps([name, target, mode, token, identity, recovery]).encode())
    if path.endswith("/change"):
        db.commit()
        first = opaque("startLogin", serverSetup=setup, userIdentifier=identifier,
                       registrationRecord=record, startLoginRequest=body.get("request"))
        nonce = secrets.token_urlsafe(32)
        result = dict(challenge=nonce, loginResponse=first["loginResponse"])
        if mode not in ("others", "enroll", "regenerate", "disable"):
            for field, user in (("password", target), ("recovery", "recovery/" + target)):
                result[field] = opaque("createRegistrationResponse", serverSetup=setup,
                                       userIdentifier=user, registrationRequest=body.get(field))["registrationResponse"]
        db.execute("INSERT INTO challenges VALUES (?,?,?,?)",
                   (digest(nonce.encode()), scope, first["serverLoginState"], now+120))
        return response(200, result)

    challenge = body.get("challenge")
    if not isinstance(challenge, str):
        return response(400)
    key = digest(challenge.encode())
    state = db.execute("SELECT state FROM challenges WHERE id=? AND username=?", (key, scope)).fetchone()
    if not state or not record:
        return response(401)
    if not valid_proof(db, key, state, body):
        return response(401)
    error = verify_factor(db, owner, body, now)
    if error:
        return response(error)
    db.execute("DELETE FROM challenges WHERE id=?", (key,))
    if mode == "enroll":
        if factors.enabled(db, owner):
            return response(409)
        return response(200, factors.begin(db, owner, token, now))
    if mode in ("regenerate", "disable"):
        if not factors.enabled(db, owner):
            return response(409)
        if mode == "regenerate":
            event(db, owner, "regenerate", token)
            return response(200, factors.issue(db, owner))
        event(db, owner, "disable", token)
        db.execute("DELETE FROM authenticators WHERE owner=?", (owner,))
        db.execute("DELETE FROM pending_authenticator WHERE owner=?", (owner,))
        return response(204)
    if mode != "others":
        wrapped, new, backup = (body.get(k) for k in ("wrapped", "password", "recovery"))
        if not all(isinstance(x, str) and re.fullmatch("[A-Za-z0-9_-]{256}", x) for x in (new, backup)) or not (
                isinstance(wrapped, str) and re.fullmatch("[a-f0-9]{120}", wrapped)):
            return response(400)
        if target != name and db.execute("SELECT 1 FROM identities WHERE username=?", (target,)).fetchone():
            return response(409)
        if not is_reset:
            where = " WHERE owner=? AND vault=? AND folder='' AND name='kivo-sync-31.vault'"
            args = (owner, identity[3])
            prior = db.execute("SELECT tag,length(data) FROM blobs" + where, args).fetchone()
            if not prior or prior[0] != body.get("prior"):
                return response(412)
        if mode == "rotate":
            try:
                data = bytes.fromhex(body.get("header", ""))
            except (TypeError, ValueError):
                return response(400)
            if not data.startswith(b"KIVOS43") or not 51 <= len(data) <= LIMITS["vault"]:
                return response(400)
            if usage(db, owner)[0] + len(data) - prior[1] > current[2]:
                return response(507)
            db.execute("UPDATE blobs SET tag=?,data=?" + where, ('"' + digest(data) + '"', data, *args))
        db.execute("UPDATE identities SET username=?, record=?, wrapped=? WHERE owner=?", (target, new, wrapped, owner))
        # Account recovery is opt-in. A routine credential change must not
        # silently grant reset access to holders of an old shared vault key.
        if recovery or mode == "enable":
            db.execute("INSERT OR REPLACE INTO recovery_records VALUES (?,?)", (owner, backup))
    db.execute("DELETE FROM pending_authenticator WHERE owner=?", (owner,))
    db.execute("DELETE FROM challenges WHERE username=?", (name,))
    event(db, owner, "rename" if target != name else mode, token)
    if mode != "enable":
        db.execute("DELETE FROM credentials WHERE owner=? AND digest<>?", (owner, token))
    return response(204)


def administration(db, token, body, now):
    if not admin_session(db, token):
        return response(403)
    actor = login(db, token)[0]
    username, record = db.execute("SELECT username,record FROM identities WHERE owner=?", (actor,)).fetchone()
    owner = db.execute("SELECT owner FROM proprietor WHERE singleton=1").fetchone()
    if not owner:
        return response(403)
    owner = owner[0]
    action = body.get("action")
    if action == "backup-now":
        if actor!=owner:
            return response(403)
        if not backups.configure(db,body,now):
            return response(409)
        return response(200,dict(accepted=True))
    if action == "overview":
        members = []
        for account, name, quota, admin, paused in db.execute("""
                SELECT id,username,quota,admin,id IN (SELECT owner FROM suspended)
                FROM accounts LEFT JOIN identities ON id=identities.owner ORDER BY username,id"""):
            used, _ = usage(db, account)
            members.append(dict(id=account, name=name or account, linked=bool(name), used=used, quota=quota,
                                admin=bool(admin), suspended=bool(paused), self=account==actor, owner=account==owner))
        invites = [dict(id=digest(d.encode()), expires=e, quota=q) for d,e,q in db.execute(
            "SELECT digest,expires,quota FROM signups WHERE admin=0 AND expires>? ORDER BY expires", (now,))]
        disk,plan = health(db),backups.status(db)
        return response(200, dict(username=username, owner=actor==owner, members=members, invites=invites,
                                  serverName=server_name(), update=updates.status(db,now), maintenance=maintenance(db,now,disk,plan),
                                  version=VERSION, health=disk, backups=plan, used=sum(item["used"] for item in members)))
    target = body.get("target")
    quota = body.get("quota")
    if action == "install-update":
        if actor!=owner:
            return response(403)
        if not updates.permitted(db,body,now):
            return response(412)
        row=db.execute("SELECT target,phase,changed FROM server_update").fetchone()
    elif action == "backup-policy":
        if actor!=owner or not backups.status(db):
            return response(403)
        target,quota=body.get("hours"),body.get("keep")
        row=db.execute("SELECT hours,keep FROM server_backup").fetchone()
    elif action not in ("quota", "promote", "demote", "suspend", "resume", "cancel") or not isinstance(target, str):
        return response(400)
    elif action == "cancel":
        if not re.fullmatch("[a-f0-9]{64}",target):
            return response(400)
        row = next((d for d, in db.execute("SELECT digest FROM signups WHERE admin=0 AND expires>?", (now,))
                    if secrets.compare_digest(digest(d.encode()), target)), None)
        if not row:
            return response(412)
    else:
        row = db.execute("""SELECT username,admin,quota,id IN (SELECT owner FROM suspended)
                            FROM accounts LEFT JOIN identities ON id=identities.owner WHERE id=?""",(target,)).fetchone()
        if not row:
            return response(412)
        if (target==actor and action!="quota") or (target==owner and actor!=owner) or (
                actor!=owner and (row[1] or action in ("promote","demote"))):
            return response(403)
        if action in ("promote","demote") and (not row[0] or row[3]):
            return response(409)
        if action=="quota" and (type(quota) is not int or not 1<=quota<=1048576 or quota<<20 < usage(db,target)[0]):
            return response(400)
    # One password confirmation authorizes only this action on this exact account state.
    scope = "admin:"+digest(json.dumps([token,record,action,target,quota,row]).encode())
    db.execute("DELETE FROM challenges WHERE expires<=?",(now,))
    if "request" in body:
        if db.execute("SELECT count(*) FROM challenges WHERE username LIKE 'admin:%'").fetchone()[0]>=100:
            return response(429)
        setup = db.execute("SELECT setup FROM auth_setup").fetchone()[0]
        first = opaque("startLogin",serverSetup=setup,userIdentifier=username,
                       registrationRecord=record,startLoginRequest=body["request"])
        nonce = secrets.token_urlsafe(32)
        db.execute("INSERT INTO challenges VALUES (?,?,?,?)",
                   (digest(nonce.encode()),scope,first["serverLoginState"],now+120))
        return response(200,dict(challenge=nonce,loginResponse=first["loginResponse"]))
    nonce = body.get("challenge")
    if not isinstance(nonce,str):
        return response(400)
    key = digest(nonce.encode())
    state = db.execute("SELECT state FROM challenges WHERE id=? AND username=?",(key,scope)).fetchone()
    if not state:
        return response(412)
    if not valid_proof(db, key, state, body):
        return response(401)
    error = verify_factor(db, actor, body, now)
    if error:
        return response(error)
    db.execute("DELETE FROM challenges WHERE id=?", (key,))
    if action=="install-update":
        updates.queue(db,now)
        return response(200,dict(accepted=True))
    if action=="backup-policy":
        return response(200,dict(accepted=True)) if backups.configure(db,body,now) else response(400)
    if action=="cancel":
        db.execute("DELETE FROM signups WHERE digest=?",(row,))
    elif action=="quota":
        db.execute("UPDATE accounts SET quota=? WHERE id=?",(quota<<20,target))
    elif action=="suspend":
        db.execute("INSERT OR IGNORE INTO suspended VALUES (?)",(target,))
        db.execute("DELETE FROM credentials WHERE owner=?",(target,))
        db.execute("DELETE FROM challenges WHERE username=?",(row[0],))
    elif action=="resume":
        db.execute("DELETE FROM suspended WHERE owner=?",(target,))
    else:
        db.execute("UPDATE identities SET admin=? WHERE owner=?",(int(action=="promote"),target))
    if action != "cancel":
        event(db, target, action)
    return response(204)


def auth_request(env, db, token):
    path = env["PATH_INFO"]
    if env["REQUEST_METHOD"] != "POST":
        return response(405)
    size = env.get("CONTENT_LENGTH", "")
    if not re.fullmatch("[0-9]{1,6}", size) or int(size) > (140000 if path == "/auth/v1/commit" else 9999):
        return response(413)
    try:
        body = json.loads(env["wsgi.input"].read(int(env["CONTENT_LENGTH"])))
    except (ValueError, RecursionError):
        return response(400)
    if not isinstance(body, dict):
        return response(400)
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    if path == "/auth/v1/activate":
        current = login(db,token)
        if not current or not account_session(db,token):
            return response(403)
        owner = current[0]
        error = verify_factor(db,owner,body,now,enrollment=token)
        if error:
            return response(error)
        db.execute("DELETE FROM credentials WHERE owner=? AND digest<>?", (owner,token))
        event(db, owner, "enroll", token)
        return response(200, factors.issue(db,owner))
    if path == "/auth/v1/admin":
        return administration(db, token, body, now)
    if path == "/auth/v1/invite":
        if not admin_session(db, token):
            return response(403)
        quota = body.get("quota", 8192)
        if type(quota) is not int or not 1 <= quota <= 1048576:
            return response(400)
        if db.execute("SELECT count(*) FROM signups WHERE expires>?", (now,)).fetchone()[0] >= 100:
            return response(429)
        error = verify_factor(db, login(db,token)[0], body, now)
        if error:
            return response(error)
        return response(201, issue_signup(db, quota=quota))
    if path == "/auth/v1/logout":
        current = login(db, token)
        if current and account_session(db, token):
            event(db, current[0], "logout", token)
        db.execute("DELETE FROM credentials WHERE digest=? AND digest IN (SELECT credential FROM sessions)", (token,))
        return response(204)
    name = body.get("username")
    if not isinstance(name, str) or not re.fullmatch("[a-z0-9][a-z0-9._-]{2,47}", name):
        return response(400)
    if path not in ("/auth/v1/signup", "/auth/v1/register", "/auth/v1/login", "/auth/v1/finish", "/auth/v1/change", "/auth/v1/commit"):
        return response(404)
    db.execute("DELETE FROM challenges WHERE expires<=?", (now,))
    db.execute("DELETE FROM throttle WHERE until<=?", (now,))
    # Charge the account once per sign-in or change attempt. A valid
    # password can require several HTTP exchanges to verify a second factor.
    buckets = [("*", 240)]
    if path.endswith(("/login", "/change", "/signup")):
        buckets.append((name, 12))
    for bucket, limit in buckets:
        db.execute("""INSERT INTO throttle VALUES (?,?,1)
                   ON CONFLICT(name) DO UPDATE SET attempts=attempts+1""", (bucket, now+60))
        if db.execute("SELECT attempts FROM throttle WHERE name=?", (bucket,)).fetchone()[0] > limit:
            return response(429)
    identity = db.execute("SELECT owner,record,wrapped,vault,admin FROM identities WHERE username=?",
                          (name,)).fetchone()
    if identity and db.execute("SELECT 1 FROM suspended WHERE owner=?", (identity[0],)).fetchone():
        if path.endswith(("/signup", "/register")):
            return response(409)
        identity = None
    setup = db.execute("SELECT setup FROM auth_setup").fetchone()[0]
    if path in ("/auth/v1/signup", "/auth/v1/register"):
        claim = db.execute("""SELECT owner FROM owner_claims JOIN credentials ON credential=digest
            JOIN managers USING(credential) WHERE digest=? AND owner_claims.expires>?""", (token, now)).fetchone()
        signup = db.execute("SELECT admin,quota FROM signups WHERE digest=? AND expires>?", (token, now)).fetchone()
        if body.get("ownerSetup") and (not signup or not signup[0] or setup_state(db) != "ready"):
            return response(401)
        if not claim and not signup:
            return response(401)
        if identity or (claim and db.execute("SELECT 1 FROM identities WHERE owner=?", claim).fetchone()):
            return response(409)
        admin = 1 if claim else signup[0]
        if admin and db.execute("SELECT 1 FROM identities WHERE admin=1").fetchone():
            return response(409)
        if path.endswith("/signup"):
            db.commit()
            return response(200, opaque("createRegistrationResponse", serverSetup=setup,
                                       userIdentifier=name, registrationRequest=body.get("request")))
        record, wrapped, vault = (body.get(k) for k in ("record", "wrapped", "vault"))
        if (not all(isinstance(v, str) for v in (record, wrapped, vault))
                or not re.fullmatch("[A-Za-z0-9_-]{256}", record)
                or not re.fullmatch("[a-z0-9-]{1,48}", vault)
                or (not re.fullmatch("[a-f0-9]{120}", wrapped) if claim else wrapped != "")):
            return response(400)
        if claim:
            owner = claim[0]
            db.execute("DELETE FROM owner_claims")
            db.execute("INSERT INTO sessions VALUES (?)", (token,))
        else:
            owner = "account-" + secrets.token_hex(12)
            db.execute("INSERT INTO accounts VALUES (?,?)", (owner, signup[1]))
            db.execute("DELETE FROM signups WHERE digest=?", (token,))
        db.execute("INSERT INTO identities VALUES (?,?,?,?,?,?)", (name, owner, record, wrapped, vault, admin))
        if admin:
            db.execute("INSERT INTO proprietor VALUES (1,?)", (owner,))
            db.commit()
            if os.environ.get("KIVO_FIRST_RUN") == "1":
                try:
                    os.unlink(DB + ".setup")
                except OSError:
                    pass  # Consumed in the committed transaction, even on a read-only mount.
        return response(201, dict(linked=bool(claim)))

    if path.endswith(("/change", "/commit")):
        return change_account(db, path, token, body, name, identity, setup, now)

    if path.endswith("/login"):
        first = opaque("startLogin", serverSetup=setup, userIdentifier=name,
                       registrationRecord=identity[1] if identity else None, startLoginRequest=body.get("request"))
        nonce = secrets.token_urlsafe(32)
        db.execute("INSERT INTO challenges VALUES (?,?,?,?)",
                   (digest(nonce.encode()), name, first["serverLoginState"], now+120))
        return response(200, dict(challenge=nonce, loginResponse=first["loginResponse"]))

    challenge = body.get("challenge")
    if not isinstance(challenge, str):
        return response(400)
    key = digest(challenge.encode())
    state = db.execute("SELECT state FROM challenges WHERE id=? AND username=?", (key, name)).fetchone()
    if not state or not identity:
        return response(401)
    if not valid_proof(db, key, state, body):
        return response(401)
    owner, record, wrapped, vault, admin = identity
    error = verify_factor(db, owner, body, now)
    if error:
        return response(error)
    db.execute("DELETE FROM challenges WHERE id=?", (key,))
    if token:
        current = login(db, token)
        if not current and body.get("renew") is True and body.get("vault") == vault and db.execute(
                "SELECT 1 FROM revoked WHERE digest=? AND owner=? AND expires>?", (token, owner, now)).fetchone():
            return new_session(db, owner, vault, wrapped, admin, body, resumed=True)
        if not current or current[0] != owner or body.get("vault") != vault:
            return response(409)
        db.execute("INSERT OR IGNORE INTO sessions VALUES (?)", (token,))
        db.execute("INSERT OR IGNORE INTO managers VALUES (?)", (token,))
        event(db, owner, "login", token)
        return response(200, dict(resumed=True, vault=vault, wrapped=wrapped, owner=owner))
    return new_session(db, owner, vault, wrapped, admin, body)


def new_session(db, owner, vault, wrapped, admin, body, resumed=False):
    if db.execute("SELECT count(*) FROM credentials WHERE owner=? AND expires IS NULL", (owner,)).fetchone()[0] >= 100:
        return response(429)
    secret = secrets.token_urlsafe(32)
    key = digest(secret.encode())
    device = body.get("device")
    if not isinstance(device, str) or not re.fullmatch("[a-z0-9-]{1,34}", device):
        return response(400)
    db.execute("INSERT INTO credentials VALUES (?,?,?,NULL)", (key, owner, device+"-"+secrets.token_hex(5)))
    db.execute("INSERT INTO sessions VALUES (?)", (key,))
    db.execute("INSERT INTO managers VALUES (?)", (key,))
    event(db, owner, "login", key)
    return response(201, dict(token=secret, resumed=resumed, vault=vault, wrapped=wrapped, admin=bool(admin), owner=owner))

def device_access(env, db, token):
    method = env["REQUEST_METHOD"]
    match = re.fullmatch(r"/v1/devices(?:/([a-z0-9-]{1,48}))?", env["PATH_INFO"])
    if not match:
        return response(404)
    target = match[1]
    db.execute("BEGIN IMMEDIATE")
    account = login(db, token)
    if not account:
        return response(401)
    owner, current, quota = account
    manager = bool(db.execute("SELECT 1 FROM managers WHERE credential=?", (token,)).fetchone())
    now = int(time.time())
    if not target and method == "GET":
        used, _ = usage(db, owner)
        devices = []
        signed = account_session(db, token)
        platform = env.get("HTTP_X_KIVO_PLATFORM")
        if signed and platform in ("Windows", "macOS", "Linux", "Android", "iOS"):
            db.execute("""INSERT INTO platforms VALUES (?,?) ON CONFLICT(credential)
                          DO UPDATE SET os=excluded.os WHERE os<>excluded.os""", (token, platform))
        platforms = dict(db.execute("SELECT credential,os FROM platforms JOIN credentials ON credential=digest WHERE owner=?", (owner,)))
        events = [dict(id=i, time=t, kind=k, device=d) for i,t,k,d in db.execute(
            "SELECT id,happened,kind,device FROM security_events WHERE owner=? ORDER BY id DESC LIMIT 50", (owner,))] if signed else []
        if manager:
            rows = db.execute("""SELECT device,expires,digest,credential IS NOT NULL
                FROM credentials LEFT JOIN managers ON credential=digest
                WHERE owner=? AND (expires IS NULL OR expires>?) ORDER BY device""", (owner, now))
            for name, expires, key, granted in rows:
                session = db.execute("SELECT 1 FROM sessions WHERE credential=?", (key,)).fetchone()
                seen = db.execute("SELECT seen FROM activity WHERE credential=?", (key,)).fetchone()
                devices.append(dict(name=name, platform=platforms.get(key), session=bool(session), expires=expires, manager=bool(granted), lastSeen=seen[0] if seen else None,
                                    removable=bool(session and key != token and account_session(db, token)),
                                    revision=digest(key.encode())))
        identity = db.execute("SELECT username FROM identities WHERE owner=?", (owner,)).fetchone()
        can_claim = manager and not identity and bool(db.execute(
            "SELECT 1 FROM owner_claims WHERE credential=? AND expires>?", (token, now)).fetchone())
        return response(200, dict(username=identity[0] if identity else None, account=owner, current=current,
                                  factor=factors.status(db,owner) if account_session(db,token) else None,
                                  signedIn=signed, events=events, serverName=server_name(), version=VERSION, protocol=1,
                                  recovery=bool(db.execute("SELECT 1 FROM recovery_records WHERE owner=?", (owner,)).fetchone()),
                                  admin=admin_session(db, token), claim=can_claim, manager=manager, devices=devices,
                                  used=used, quota=quota))
    if not manager:
        return response(403)
    if target and method == "POST":
        if factors.enabled(db,owner):
            return response(403)
        count = db.execute("""SELECT count(*) FROM credentials WHERE owner=?
                              AND (expires IS NULL OR expires>?)""", (owner, now)).fetchone()[0]
        if count >= 100:
            return response(429)
        try:
            secret = invite(db, owner, target)
        except sqlite3.IntegrityError:
            return response(409)
        return response(201, dict(invitation=secret, expires=now+900))
    if target and method == "DELETE":
        row = db.execute("SELECT digest FROM credentials WHERE owner=? AND device=?",
                         (owner, target)).fetchone()
        if not row:
            return response(404)
        if row[0] == token or (db.execute("SELECT 1 FROM managers WHERE credential=?", row).fetchone()
                              and not (account_session(db, row[0]) and account_session(db, token))):
            return response(403)
        if env.get("HTTP_IF_MATCH") != '"' + digest(row[0].encode()) + '"':
            return response(412)
        event(db, owner, "revoke", row[0])
        db.execute("DELETE FROM credentials WHERE digest=?", row)
        return response(204)
    return response(405)


def handle(env, db):
    method, path = env["REQUEST_METHOD"], env["PATH_INFO"]
    if path == "/invite" and method == "GET":
        page = b"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Kivo Cloud invitation</title><style>body{background:#101827;color:#eff5ff;font:17px/1.6 system-ui;max-width:32em;margin:15vh auto;padding:24px}b{color:#79f3db}</style>
<h1>Kivo Cloud invitation</h1><p>Open Kivo and choose <b>Settings &rarr; Sync &rarr; Enter invitation</b>.
Paste the full link from this page to create your account in Kivo.</p>
<p>New to Kivo? Ask your server administrator for the preview installer. Keep this invitation private.</p>"""
        return 200, [("Content-Type","text/html; charset=utf-8"),("Cache-Control","no-store"),
                     ("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")], page
    if path == "/healthz" and method == "GET":
        db.execute("SELECT 1 FROM accounts LIMIT 1")
        info={"status": "ok", "version": 48}
        info.update(release=VERSION,protocol=1)
        return response(200,info)
    if (env.get("HTTP_X_KIVO_STORAGE") != "1" or env.get("HTTP_ORIGIN") not in (None, "null")
            or env.get("QUERY_STRING") or env.get("HTTP_TRANSFER_ENCODING")):
        return response(403)
    auth = re.fullmatch(r"Bearer ([\w-]{43})", env.get("HTTP_AUTHORIZATION", ""), re.ASCII)
    if path == "/v1/setup" and method == "GET":
        return response(200, dict(service="Kivo Cloud", version=VERSION, protocol=1, setup=setup_state(db)))
    if path.startswith("/auth/v1/"):
        try:
            return auth_request(env, db, digest(auth[1].encode()) if auth else "")
        except ValueError:
            return response(401)
        except subprocess.SubprocessError:
            return response(503)
    if not auth:
        return response(401)
    token = digest(auth[1].encode())
    if path == "/v1/devices" or re.fullmatch(r"/v1/devices/[a-z0-9-]{1,48}", path):
        return device_access(env, db, token)
    if path == "/v1/session" and method == "POST":
        # Consume the invitation and replace it atomically. No vault key here.
        key = secrets.token_urlsafe(32)
        changed = db.execute("""UPDATE credentials SET digest=?,expires=NULL
                                WHERE digest=? AND expires>? AND owner NOT IN (SELECT owner FROM suspended) AND owner NOT IN (SELECT owner FROM authenticators)""",
                             (digest(key.encode()), token, int(time.time())))
        if changed.rowcount:
            who = digest(key.encode())
            event(db, login(db, who)[0], "join", who)
            return response(201, {"token": key})
        return response(401)

    # Sample reads too, without requiring a writer lock on every download.
    if method in ("GET", "HEAD"):
        seen = db.execute("SELECT seen FROM activity WHERE credential=?", (token,)).fetchone()
        if not seen or int(time.time())-seen[0] >= 300:
            db.execute("BEGIN IMMEDIATE")
            login(db, token)
            db.commit()
    account = login(db, token)
    if not account:
        return response(401)
    owner, device, quota = account
    if path == "/v1/session" and method == "GET":
        used, count = usage(db, owner)
        return response(200, dict(account=owner, device=device, used=used, quota=quota, objects=count))
    match = ROUTE.fullmatch(path)
    if not match:
        return response(404)
    vault, folder, name = match.groups()
    key = (owner, vault, folder, name)
    where = " WHERE owner=? AND vault=? AND folder=? AND name=?"
    if not name:
        if method != "GET":
            return response(405)
        rows = db.execute("""SELECT name,length(data),tag FROM blobs
                             WHERE owner=? AND vault=? AND folder=? ORDER BY name""", key[:3])
        return response(200, rows.fetchall())
    kind = name.split(".")[-1]
    if method in ("GET", "HEAD"):
        column = "data" if method == "GET" else "length(data)"
        row = db.execute("SELECT tag," + column + " FROM blobs" + where, key).fetchone()
        if not row:
            return response(404)
        if method == "HEAD":
            return response(200, tag=row[0], size=row[1])
        return response(200, row[1], row[0])
    if method == "DELETE" and kind in ("request", "answer"):
        db.execute("BEGIN IMMEDIATE")
        if login(db, token) != account:
            return response(401)
        db.execute("DELETE FROM blobs" + where, key)
        return response(204)
    if method != "PUT":
        return response(405)
    size = env.get("CONTENT_LENGTH", "")
    if not re.fullmatch("[0-9]{1,10}", size) or not 0 < int(size) <= LIMITS[kind]:
        return response(413)
    data = env["wsgi.input"].read(int(size))
    if len(data) != int(size):
        return response(400)
    tag = '"' + digest(data) + '"'
    db.execute("BEGIN IMMEDIATE")
    # Recheck authorization after receiving a potentially large upload.
    if login(db, token) != account:
        return response(401)
    prior = db.execute("SELECT tag,length(data) FROM blobs" + where, key).fetchone()
    if prior and kind == "vault" and db.execute(
            "SELECT 1 FROM identities WHERE owner=? AND vault=?", (owner, vault)).fetchone():
        return response(409)
    if prior:
        if (kind not in ("vault", "replica") or env.get("HTTP_IF_MATCH") != prior[0]
                or "HTTP_IF_NONE_MATCH" in env):
            return response(412)
    elif env.get("HTTP_IF_NONE_MATCH") != "*" or "HTTP_IF_MATCH" in env:
        return response(412)
    used, count = usage(db, owner)
    if used + len(data) - (prior[1] if prior else 0) > quota or (not prior and count >= MAX_ITEMS):
        return response(507)
    db.execute("INSERT OR REPLACE INTO blobs VALUES (?,?,?,?,?,?)", (*key, tag, data))
    return response(201, tag=tag)


def usage(db, owner):
    return db.execute("SELECT coalesce(sum(length(data)),0),count(*) FROM blobs WHERE owner=?",
                      (owner,)).fetchone()


def app(env, start_response):
    try:
        with database() as db:
            result = handle(env, db)
    except sqlite3.OperationalError:
        result = response(503)
    code, headers, body = result
    start_response(f"{code} {HTTPStatus(code).phrase}", headers)
    return [b"" if env["REQUEST_METHOD"] == "HEAD" else body]


def label(value):
    if not re.fullmatch("[a-z0-9-]{1,48}", value):
        raise argparse.ArgumentTypeError("Use 1-48 lowercase letters, digits or hyphens")
    return value


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("snapshot")
    commands.add_parser("bootstrap")
    commands.add_parser("signup")
    claim = commands.add_parser("claim-owner")
    claim.add_argument("account", type=label)
    claim.add_argument("device", type=label)
    create = commands.add_parser("create")
    create.add_argument("account", type=label)
    create.add_argument("--quota-mib", type=int, default=8192)
    for name in ("invite", "revoke", "devices", "grant", "ungrant"):
        cmd = commands.add_parser(name)
        cmd.add_argument("account", type=label)
        if name != "devices":
            cmd.add_argument("device", type=label)
    args = parser.parse_args()
    if args.command == "snapshot":
        return snapshot()
    if args.command == "init":
        initialize()
        return prepare_setup()
    with database() as db:
        if args.command in ("bootstrap", "signup"):
            db.execute("BEGIN IMMEDIATE")
            try:
                invitation = issue_signup(db, args.command == "bootstrap")
            except ValueError as exc:
                parser.error(str(exc))
            db.commit()
            print(invitation["invitation"])
        elif args.command == "claim-owner":
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM identities WHERE admin=1 OR owner=?", (args.account,)).fetchone():
                parser.error("Already configured")
            row = db.execute("""SELECT digest FROM credentials JOIN managers ON credential=digest
                                WHERE owner=? AND device=? AND expires IS NULL""", (args.account, args.device)).fetchone()
            if not row:
                parser.error("An enrolled manager is required")
            db.execute("DELETE FROM owner_claims")
            db.execute("DELETE FROM signups WHERE admin=1")
            db.execute("INSERT INTO owner_claims VALUES (?,?)", (row[0], int(time.time())+86400))
        elif args.command == "create":
            db.execute("INSERT INTO accounts VALUES (?,?)", (args.account, args.quota_mib << 20))
        elif args.command == "invite":
            secret = invite(db, args.account, args.device)
            db.commit()
            print(secret)
        elif args.command in ("grant", "ungrant"):
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT digest FROM credentials WHERE owner=? AND device=?
                                AND expires IS NULL""", (args.account, args.device)).fetchone()
            if not row:
                parser.error("Enroll the device first")
            if args.command == "grant":
                db.execute("INSERT OR IGNORE INTO managers VALUES (?)", row)
            else:
                db.execute("DELETE FROM managers WHERE credential=?", row)
        elif args.command == "revoke":
            if not db.execute("DELETE FROM credentials WHERE owner=? AND device=?",
                              (args.account, args.device)).rowcount:
                parser.error("Unknown device")
        else:
            for device, expires in db.execute("SELECT device,expires FROM credentials WHERE owner=?",
                                              (args.account,)):
                print(device, "active" if expires is None else "pending" if expires > time.time() else "expired")


if __name__ == "__main__":
    try:
        main()
    except sqlite3.IntegrityError:
        raise SystemExit("Check account, unique device name and positive quota")
