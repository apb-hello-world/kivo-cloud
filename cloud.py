"""Kivo Cloud 48. Encrypted objects and account-scoped device access."""
import argparse
import hashlib
import json
import os
import re
import secrets
import sqlite3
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
            CREATE TABLE IF NOT EXISTS blobs (
                owner TEXT NOT NULL REFERENCES accounts(id), vault TEXT NOT NULL,
                folder TEXT NOT NULL, name TEXT NOT NULL, tag TEXT NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY(owner,vault,folder,name)
            );
        """)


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
                        ON owner=id WHERE digest=? AND expires IS NULL""", (token,)).fetchone()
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


def handle(env, db):
    method, path = env["REQUEST_METHOD"], env["PATH_INFO"]
    if path == "/healthz" and method == "GET":
        db.execute("SELECT 1 FROM accounts LIMIT 1")
        return response(200, {"status": "ok", "version": 48})
    if (env.get("HTTP_X_KIVO_STORAGE") != "1" or env.get("HTTP_ORIGIN") not in (None, "null")
            or env.get("QUERY_STRING") or env.get("HTTP_TRANSFER_ENCODING")):
        return response(403)
    auth = re.fullmatch(r"Bearer ([\w-]{43})", env.get("HTTP_AUTHORIZATION", ""), re.ASCII)
    if not auth:
        return response(401)
    token = digest(auth[1].encode())
    if path == "/v1/session" and method == "POST":
        # Consume the invitation and replace it atomically. No vault key here.
        key = secrets.token_urlsafe(32)
        changed = db.execute("""UPDATE credentials SET digest=?,expires=NULL
                                WHERE digest=? AND expires>?""",
                             (digest(key.encode()), token, int(time.time())))
        return response(201, {"token": key}) if changed.rowcount else response(401)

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
    create = commands.add_parser("create")
    create.add_argument("account", type=label)
    create.add_argument("--quota-mib", type=int, default=8192)
    for name in ("invite", "revoke", "devices"):
        cmd = commands.add_parser(name)
        cmd.add_argument("account", type=label)
        if name != "devices":
            cmd.add_argument("device", type=label)
    args = parser.parse_args()
    if args.command == "init":
        return initialize()
    with database() as db:
        if args.command == "create":
            db.execute("INSERT INTO accounts VALUES (?,?)", (args.account, args.quota_mib << 20))
        elif args.command == "invite":
            secret = invite(db, args.account, args.device)
            db.commit()
            print(secret)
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
