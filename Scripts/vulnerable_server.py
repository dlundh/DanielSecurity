#!/usr/bin/env python3
"""A deliberately vulnerable HTTP server for DanielSecurity's self-test.

Binds to 127.0.0.1 only. Each route has one known flaw (or none, for false-positive checks).
Usage: python3 Scripts/vulnerable_server.py [port]    then: DanielSecurity --selftest http://127.0.0.1:<port>
Nothing here talks to the network beyond localhost; the "metadata" and "/etc/passwd" responses are canned text.
"""
import html, json, re, sqlite3, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qsl, unquote

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("create table items (id integer, name text)")
DB.executemany("insert into items values (?, ?)", [(1, "alpha"), (2, "bravo"), (3, "charlie")])

PAGE = "<html><head><title>t</title></head><body>{}</body></html>"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        raw_q = u.query
        q = dict(parse_qsl(raw_q, keep_blank_values=True))
        p = u.path

        if p == "/xss":                        # reflected, unencoded
            return self.send(200, PAGE.format("Results for " + q.get("q", "")))
        if p == "/safe":                       # reflected, encoded
            return self.send(200, PAGE.format("Results for " + html.escape(q.get("q", ""), quote=True)))
        if p == "/sqli":                       # string-built SQL, errors shown
            try:
                rows = DB.execute("select name from items where id = '" + q.get("id", "") + "'").fetchall()
                return self.send(200, PAGE.format(", ".join(r[0] for r in rows) or "none"))
            except Exception as e:
                return self.send(500, PAGE.format("SQLITE_ERROR: " + str(e)))
        if p == "/sqlbool":                    # string-built SQL, errors hidden
            try:
                rows = DB.execute("select name from items where id = '" + q.get("id", "") + "'").fetchall()
            except Exception:
                rows = []
            return self.send(200, PAGE.format(("Found: " + rows[0][0] + " " * 200) if rows else "Not found"))
        if p == "/sqlsafe":                    # parameterised
            rows = DB.execute("select name from items where id = ?", (q.get("id", ""),)).fetchall()
            return self.send(200, PAGE.format(rows[0][0] if rows else "Not found"))
        if p == "/ssti":                       # evaluates {{a*b}}
            name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), q.get("name", ""))
            return self.send(200, PAGE.format("Hello " + html.escape(name)))
        if p == "/nosql":                      # user[$ne]=x bypasses the filter
            if any(k.startswith("user[") for k in q):
                return self.send(200, json.dumps([{"id": i, "user": "u%d" % i} for i in range(5)]), "application/json")
            return self.send(200, json.dumps([]), "application/json")
        if p == "/file":                       # naive file include
            f = unquote(q.get("file", ""))
            if "etc/passwd" in f.replace("....//", "../"):
                return self.send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return self.send(404, "no such file", "text/plain")
        if p == "/redirect":                   # open redirect
            return self.send(302, "", headers={"Location": q.get("next", "/")})
        if p == "/crlf":                       # CRLF: decoded value split into headers
            nxt = unquote(re.search(r"next=([^&]*)", raw_q).group(1)) if "next=" in raw_q else "/"
            first, *rest = nxt.split("\r\n")
            extra = dict(l.split(": ", 1) for l in rest if ": " in l)
            return self.send(302, "", headers={"Location": first, **extra})
        if p == "/safe-redirect":              # only relative paths
            nxt = q.get("next", "/").replace("\r", "").replace("\n", "")
            return self.send(302, "", headers={"Location": nxt if nxt.startswith("/") and not nxt.startswith("//") else "/"})
        if p == "/fetch":                      # SSRF: "fetches" the URL
            url = q.get("url", "")
            if "169.254.169.254" in url or "a9fe:a9fe" in url:
                return self.send(200, "ami-id\ninstance-id\niam/\n", "text/plain")
            return self.send(200, "fetched", "text/plain")
        if p == "/admin":                      # protected, but the trailing-slash variant isn't
            return self.send(403, json.dumps({"message": "Forbidden"}), "application/json")
        if p == "/admin/":
            return self.send(200, json.dumps({"users": [{"id": 1, "email": "a@example.com"}, {"id": 2, "email": "b@example.com"}]}), "application/json")
        if p.lower().startswith("/locked") or p.startswith("//locked") or p.startswith("/./locked"):
            return self.send(403, json.dumps({"message": "Forbidden"}), "application/json")
        return self.send(404, PAGE.format("not found"))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"vulnerable test server on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()
