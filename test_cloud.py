"""Run locally with Python, or against a dedicated Compose instance with --compose."""
import concurrent.futures
import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import cloud


class Parallel(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def check(port, admin):
    def request(key, method, path, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            headers["X-Kivo-Storage"] = "1"
            if key:
                headers["Authorization"] = "Bearer " + key
            conn.request(method, path, body, headers)
            r = conn.getresponse()
            return r.status, r.read(), r.getheader("ETag"), r.getheader("Content-Length")
        finally:
            conn.close()

    def enroll(owner, device):
        invitation = admin("invite", owner, device)
        assert request(invitation, "GET", "/v1/home/")[0] == 401
        result = request(invitation, "POST", "/v1/session")
        assert result[0] == 201
        assert request(invitation, "POST", "/v1/session")[0] == 401
        return json.loads(result[1])["token"]

    a, b = ["check-" + secrets.token_hex(8) for _ in range(2)]
    for owner in (a, b):
        admin("create", owner, "--quota-mib", "1")
    alice = enroll(a, "desktop")
    laptop = enroll(a, "laptop")
    bob = enroll(b, "desktop")
    try:
        home = "/v1/home/"
        obj = home + "kivo-sync-31.vault"
        create = {"If-None-Match": "*"}
        assert request(None, "GET", home)[0] == 401
        assert request(alice, "GET", home, Origin="https://example.org")[0] == 403
        assert request(alice, "PUT", obj, b"v1", **create)[0] == 201
        assert request(alice, "PUT", obj, b"v2", **create)[0] == 412
        assert request(bob, "GET", obj)[0] == 404
        assert json.loads(request(bob, "GET", home)[1]) == []
        assert request(bob, "PUT", obj, b"private", **create)[0] == 201
        assert request(laptop, "GET", obj)[1] == b"v1"
        status, body, tag, size = request(laptop, "HEAD", obj)
        assert (status, body, size) == (200, b"", "2")
        assert json.loads(request(alice, "GET", home)[1]) == [[obj[len(home):], 2, tag]]
        assert request(alice, "GET", "/v1/other/")[1] == b"[]"

        def update(data):
            return request(alice, "PUT", obj, data, **{"If-Match": tag})[0]

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(update, [b"v2", b"v3"])) == [201, 412]
        assert request(bob, "GET", obj)[1] == b"private"
        folder = home + "generation-" + "a"*32 + "/"
        pairing = folder + "b"*32 + ".request"
        assert request(alice, "PUT", pairing, b"p", **create)[0] == 201
        assert len(json.loads(request(alice, "GET", home)[1])) == 1
        assert request(laptop, "DELETE", pairing)[0] == 204
        assert request(alice, "DELETE", obj)[0] == 405
        replica = folder + "a"*36 + ".replica"
        assert request(alice, "PUT", replica, b"x"*(1 << 20), **create)[0] == 507
        assert json.loads(request(alice, "GET", "/v1/session")[1])["used"] == 2
        admin("revoke", a, "desktop")
        assert request(alice, "GET", obj)[0] == 401
        assert request(laptop, "GET", obj)[0] == 200
        print("PASS enrollment, isolation, concurrency, inventory, quota, pairing and revocation")
    finally:
        admin("revoke", a, "laptop")
        admin("revoke", b, "desktop")


def main():
    if not __debug__:
        raise RuntimeError("Assertions required")
    if sys.argv[1:] == ["--compose"]:
        command = ["docker", "compose", "exec", "-T", "cloud", "python", "cloud.py"]
        port = int(os.environ.get("KIVO_PORT", "18448"))
        check(port, lambda *args: subprocess.check_output(command + list(args), text=True).strip())
        return
    with tempfile.TemporaryDirectory() as tmp:
        cloud.DB = os.environ["KIVO_DB"] = str(Path(tmp) / "test.db")
        cloud.initialize()
        with make_server("127.0.0.1", 0, cloud.app, Parallel, Quiet) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            check(server.server_port, lambda *args: subprocess.check_output(
                [sys.executable, cloud.__file__, *args], text=True).strip())
            server.shutdown()


if __name__ == "__main__":
    main()
