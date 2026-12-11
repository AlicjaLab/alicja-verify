"""Offline stand-in for alicjalab.com + an Esplora explorer, served from tests/fixtures on 127.0.0.1."""
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def _rb(p):
    with open(p, "rb") as f:
        return f.read()


class Site:
    def __init__(self, fixdir=FIX, blocks=None):
        self.fix = fixdir
        with open(os.path.join(fixdir, "api_ots.json")) as f:
            self.api = json.load(f)
        with open(os.path.join(fixdir, "blocks.json")) as f:
            self.blocks = blocks or json.load(f)
        self.requests = []
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, body=b"", ctype="text/plain"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                ua = self.headers.get("User-Agent", "")
                site.requests.append((self.path, ua))
                # same user-agent filter as the real site: generic script clients get 403
                if ua == "" or re.match(r"(curl|wget|python-requests|python-urllib)", ua, re.I):
                    return self.send(403, b"Forbidden")
                u = urlsplit(self.path)
                q = parse_qs(u.query)
                m = re.match(r"^/en/audit$", u.path)
                if m:
                    p = int(q.get("p", ["1"])[0])
                    fn = os.path.join(site.fix, "audit_p%d.html" % p)
                    if "p" in q and p == 1:
                        return self.send(301)
                    if not os.path.isfile(fn):
                        return self.send(404)
                    return self.send(200, _rb(fn), "text/html; charset=utf-8")
                m = re.match(r"^/ots/([0-9a-f]{64})\.(json|ots)$", u.path)
                if m:
                    fn = os.path.join(site.fix, "journal", "%s.%s" % m.groups())
                    return self.send(200, _rb(fn)) if os.path.isfile(fn) else self.send(404)
                if u.path == "/api/ots":
                    h = q.get("h", [""])[0]
                    return self.send(200, json.dumps(site.api.get(h, {"found": False})).encode(), "application/json")
                m = re.match(r"^/api/block-height/(\d+)$", u.path)
                if m and m.group(1) in site.blocks:
                    return self.send(200, site.blocks[m.group(1)]["hash"].encode())
                m = re.match(r"^/api/block/([0-9a-f]{64})/header$", u.path)
                if m:
                    for b in site.blocks.values():
                        if b["hash"] == m.group(1):
                            return self.send(200, b["header"].encode())
                return self.send(404)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()
