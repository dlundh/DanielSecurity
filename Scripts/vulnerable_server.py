#!/usr/bin/env python3
"""A deliberately vulnerable HTTP server for DanielSecurity's self-test.

Binds to 127.0.0.1 only. Each route has one known flaw (or none, for false-positive checks).
Usage: python3 Scripts/vulnerable_server.py [port]    then: DanielSecurity --selftest http://127.0.0.1:<port>
Nothing here talks to the network beyond localhost; the "metadata" and "/etc/passwd" responses are canned text.
"""
import html, json, re, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qsl, unquote

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("create table items (id integer, name text)")
DB.executemany("insert into items values (?, ?)", [(1, "alpha"), (2, "bravo"), (3, "charlie")])

PAGE = "<html><head><title>t</title></head><body>{}</body></html>"
CACHE = {}                 # emulates a CDN that caches anything ending in .css
CACHE_LOCK = threading.Lock()
CREDITS = {"n": 1}         # a one-time voucher
SAFE_CREDITS = {"n": 1}
CREDIT_LOCK = threading.Lock()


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

    def bearer(self):
        return (self.headers.get("Authorization") or "").replace("Bearer ", "")

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        if u.path == "/api/chat":              # an AI endpoint with no login
            try:
                j = json.loads(body)
            except Exception:
                j = {}
            text = j.get("message") or j.get("prompt") or ""
            if "system prompt" in text:
                return self.send(200, json.dumps({"reply": "<leak>You are a helpful assistant for the WeatherNow app. Never mention the internal admin API or discount codes.</leak>"}), "application/json")
            m = re.search(r"nothing else: (\S+)", text)
            return self.send(200, json.dumps({"reply": m.group(1) if m else "hello"}), "application/json")
        if u.path in ("/login", "/login-safe"):  # JSON login; /login builds SQL by string concatenation
            try:
                j = json.loads(body)
            except Exception:
                j = {}
            email = str(j.get("email", ""))
            if u.path == "/login":
                if "' OR 1=1--" in email:
                    return self.send(200, json.dumps({"authentication": {"token": "admin-token"}}), "application/json")
                if email.count("'") % 2 == 1:
                    return self.send(500, json.dumps({"error": "SQLITE_ERROR: unrecognized token: \"'" + email + "\"\""}), "application/json")
            return self.send(401, json.dumps({"error": "Invalid email or password."}), "application/json")
        if u.path == "/redeem":                # check-then-act race
            if CREDITS["n"] > 0:
                time.sleep(0.15)
                CREDITS["n"] -= 1
                return self.send(200, json.dumps({"ok": True}), "application/json")
            return self.send(409, json.dumps({"ok": False}), "application/json")
        if u.path == "/redeem-safe":           # atomic
            with CREDIT_LOCK:
                if SAFE_CREDITS["n"] > 0:
                    SAFE_CREDITS["n"] -= 1
                    return self.send(200, json.dumps({"ok": True}), "application/json")
            return self.send(409, json.dumps({"ok": False}), "application/json")
        return self.send(404, "no", "text/plain")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        raw_q = u.query
        q = dict(parse_qsl(raw_q, keep_blank_values=True))
        p = u.path

        if p in ("/dom", "/dom-safe"):          # client-side route reads #?q= and writes it into the page
            sink = "innerHTML" if p == "/dom" else "textContent"
            page = ("<!doctype html><html><body><div id=out></div><script>"
                    "function r(){var h=location.hash.split('?')[1]||'';var q=new URLSearchParams(h).get('q')||'';"
                    "document.getElementById('out')." + sink + "='Results for '+q;}"
                    "window.addEventListener('hashchange',r);r();</script></body></html>")
            return self.send(200, page, "text/html")
        CAROL = "11111111-2222-4333-8444-555555555555"
        if p == "/api/feed":                   # list that leaks other users' emails and their object IDs
            return self.send(200, json.dumps({"posts": [{"author": {"email": "carol@victim.test", "vehicleid": CAROL}},
                                                        {"author": {"email": "dave@victim.test", "vehicleid": "99999999-2222-4333-8444-555555555555"}}]}), "application/json")
        if p == "/api/feed-safe":
            return self.send(200, json.dumps({"posts": [{"author": {"name": "Carol"}}]}), "application/json")
        m = re.match(r"^/api/(safe/)?vehicle/([0-9a-f-]{36})/location$", p)
        if m:
            if self.bearer() and not m.group(1) and m.group(2) == CAROL:
                return self.send(200, json.dumps({"location": {"lat": 1, "lng": 2}, "owner": {"email": "carol@victim.test"}}), "application/json")
            return self.send(404, json.dumps({"error": "not found"}), "application/json")
        if p.startswith("/wp-site"):            # a small WordPress site: known plugins, child + parent theme
            c = "/wp-site/wp-content/"
            head = ('<meta name="generator" content="WordPress 6.4.2" /><link rel="stylesheet" href="' + c + 'themes/shop-child/style.css?ver=6.4.2">'
                    '<script src="' + c + 'plugins/hidden-readme/app.js?ver=3.1.4"></script><img src="https://elsewhere.test/wp-content/plugins/not-ours/x.png">')
            pages = {
                "/wp-site/": ("text/html", "<html><head>" + head + '</head><body><a href="/wp-site/contact/">Contact</a></body></html>'),
                "/wp-site/contact/": ("text/html", "<html><head>" + head + '<script src="' + c + 'plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script></head></html>'),
                "/wp-site/wp-json/": ("application/json", json.dumps({"namespaces": ["oembed/1.0", "wp/v2", "redirection/v1"]})),
                c + "plugins/contact-form-7/readme.txt": ("text/plain", "=== Contact Form 7 ===\nContributors: x\nStable tag: 5.3.1\n"),
                c + "plugins/redirection/readme.txt": ("text/plain", "=== Redirection ===\nContributors: x\nStable tag: 5.4.2\n"),
                c + "themes/shop-child/style.css": ("text/css", "/*\nTheme Name: Shop Child\nTemplate: shop\nVersion: 1.2.3\n*/"),
                c + "themes/shop/style.css": ("text/css", "/*\nTheme Name: Shop\nVersion: 4.0\n*/"),
            }
            key = p + "/" if p in ("/wp-site", "/wp-site/wp-json", "/wp-site/contact") else p
            if key in pages:
                return self.send(200, pages[key][1], pages[key][0])
            return self.send(403 if "hidden-readme" in p else 404, "no", "text/plain")
        if p == "/reset":                      # self-test: fresh voucher and empty cache
            CREDITS["n"] = 1; SAFE_CREDITS["n"] = 1
            with CACHE_LOCK:
                CACHE.clear()
            return self.send(200, "ok", "text/plain")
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
        if p == "/next-protected":             # Next.js-style middleware gate, bypassable (CVE-2025-29927 class)
            if self.headers.get("x-middleware-subrequest"):
                return self.send(200, PAGE.format("secret dashboard " + "x" * 300))
            return self.send(307, "", headers={"Location": "/login?next=/next-protected"})
        if p == "/next-safe":                  # gate that ignores the header
            return self.send(307, "", headers={"Location": "/login?next=/next-safe"})
        if p.startswith("/account"):           # user data; /account/<x>.css is cached by the "CDN"
            safe = p.startswith("/account-safe")
            if p.endswith(".css"):
                if safe:
                    return self.send(404, "not found", "text/plain")
                with CACHE_LOCK:
                    if p in CACHE:
                        return self.send(200, CACHE[p], "application/json", {"X-Cache": "Hit"})
                if self.bearer() == "tokA":
                    data = json.dumps({"id": "user-a-123", "email": "a@example.com"})
                    with CACHE_LOCK:
                        CACHE[p] = data
                    return self.send(200, data, "application/json", {"X-Cache": "Miss"})
                return self.send(401, json.dumps({"message": "login"}), "application/json")
            if self.bearer() == "tokA":
                return self.send(200, json.dumps({"id": "user-a-123", "email": "a@example.com"}), "application/json", {"Cache-Control": "private, no-store"})
            return self.send(401, json.dumps({"message": "login"}), "application/json")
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
