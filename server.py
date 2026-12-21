"""Single-owner encrypted object store behind Tailscale Serve on a private socket."""
import contextlib, hashlib, json, os, re, socketserver, sqlite3, threading
from http.server import BaseHTTPRequestHandler

owner = os.environ["KIVO_OWNER"]
db = os.path.join(os.environ["STATE_DIRECTORY"], "vaults.db")
sock = os.path.join(os.environ["RUNTIME_DIRECTORY"], "cloud.sock")
if not owner:
    raise ValueError("Missing owner")
uid = r"[0-9a-f-]{36}"
route = re.compile(r"/v1/([a-z0-9-]{1,48})/((?:generation-[a-f0-9]{32}/)?)(kivo-sync-31\.vault|previous-"+uid+r"\.header|"+uid+r"\.(?:replica|asset)|[a-f0-9]{32}\.(?:answer|request))?")
limits = {"vault":65536, "header":65536, "replica":64<<20, "asset":(128<<20)+28, "request":2048, "answer":384}
with contextlib.closing(sqlite3.connect(db)) as conn:
    conn.execute("CREATE TABLE IF NOT EXISTS objects (path TEXT PRIMARY KEY, tag TEXT NOT NULL, data BLOB NOT NULL)")
    conn.commit()

class Handler(BaseHTTPRequestHandler):
    timeout = 45
    def log_message(self, *args):
        pass

    def reply(self, status, data=b"", tag=None, length=None):
        self.send_response(status)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Type","application/octet-stream")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(data) if length is None else length))
        if tag:
            self.send_header("ETag",tag)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def handle_object(self):
        if (self.headers.get_all("Tailscale-User-Login") != [owner] or
                self.headers.get("X-Kivo-Storage") != "1" or self.headers.get("Origin") not in (None,"null")):
            return self.reply(403)
        match = route.fullmatch(self.path)
        if not match:
            return self.reply(404)
        vault, folder, name = match.groups()
        with contextlib.closing(sqlite3.connect(db,timeout=10)) as con:
            if not name:
                if self.command != "GET":
                    return self.reply(405)
                rows = con.execute("SELECT path, length(data), tag FROM objects WHERE path GLOB ? ORDER BY path LIMIT 20001",(self.path+"*",)).fetchall()
                if len(rows)>20000:
                    return self.reply(413)
                return self.reply(200,json.dumps([[p[len(self.path):],n,t] for p,n,t in rows if "/" not in p[len(self.path):]]).encode())
            key = (self.path,)
            if self.command in ("GET","HEAD"):
                row = con.execute("SELECT tag,length(data) FROM objects WHERE path=?",key).fetchone()
                if not row:
                    return self.reply(404)
                if self.command=="HEAD":
                    return self.reply(200,tag=row[0],length=row[1])
                tag,data=con.execute("SELECT tag,data FROM objects WHERE path=?",key).fetchone() or (None,None)
                return self.reply(200,data,tag) if data is not None else self.reply(404)
            kind=name.split(".")[-1]
            if self.command=="DELETE":
                if kind not in ("request","answer"):
                    return self.reply(405)
                with con:
                    con.execute("DELETE FROM objects WHERE path=?",key)
                return self.reply(204)
            size=self.headers.get("Content-Length","")
            if not size.isdecimal() or len(size)>10 or not 0<int(size)<=limits[kind] or self.headers.get("Transfer-Encoding"):
                return self.reply(413)
            data=self.rfile.read(int(size))
            if len(data)!=int(size):
                return self.reply(400)
            tag='"'+hashlib.sha256(data).hexdigest()+'"'
            with con:
                con.execute("BEGIN IMMEDIATE")
                prior=con.execute("SELECT tag FROM objects WHERE path=?",key).fetchone()
                if (prior and (kind not in ("replica","vault") or prior[0]!=self.headers.get("If-Match"))) or (not prior and self.headers.get("If-None-Match")!="*"):
                    return self.reply(412)
                total=con.execute("SELECT coalesce(sum(length(data)),0) FROM objects").fetchone()[0]
                if total+len(data)>8<<30:
                    return self.reply(507)
                con.execute("INSERT OR REPLACE INTO objects VALUES (?,?,?)",(self.path,tag,data))
            self.reply(201,tag=tag)
    do_GET=do_HEAD=do_PUT=do_DELETE=handle_object

class Server(socketserver.ThreadingUnixStreamServer):
    slots=threading.BoundedSemaphore(4)
    def process_request_thread(self,*args):
        with self.slots:
            super().process_request_thread(*args)

if os.path.exists(sock):
    os.unlink(sock)
with Server(sock, Handler) as server:
    server.serve_forever()
