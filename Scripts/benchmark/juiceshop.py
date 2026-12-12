#!/usr/bin/env python3
"""Benchmark DanielSecurity against OWASP Juice Shop (a deliberately vulnerable shop with published flaws).

    docker run -d --name ds-juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
    python3 Scripts/benchmark/juiceshop.py setup  <data-folder>     # test users + a project, in a separate data folder
    source <data-folder>/tokens.env
    DANIELSECURITY_HOME=<data-folder> DanielSecurity --scan JuiceShop
    python3 Scripts/benchmark/juiceshop.py score  <data-folder>     # what was found and what was missed

The ground truth below lists Juice Shop flaws a black-box scanner with two user accounts could find in
principle. Flaws that need a human (business logic, social engineering, crypto puzzles) aren't counted.
"""
import glob, json, os, sys, urllib.request

BASE = "http://127.0.0.1:3000"

# (flaw, how it's reachable, check-ID prefixes that count as found, text the finding's resource/title must contain)
GROUND_TRUTH = [
    ("SQL injection in product search (GET /rest/products/search?q=)", "GET parameter", ["attack.inject.sqli"], "/rest/products/search"),
    ("SQL injection in login (POST /rest/user/login)", "POST body", ["attack.inject.sqli", "attack.inject.body_sqli", "attack.inject.login_bypass"], "/rest/user/login"),
    ("Unsigned (alg=none) JWT accepted", "token", ["attack.api.alg_none", "attack.auth.jwt_forgery", "web.auth.alg_none"], ""),
    ("JWT forged with the exposed public key (RS256->HS256)", "token", ["attack.auth.jwt_forgery"], ""),
    ("Ordinary user can list all users (GET /api/Users)", "access control", ["attack.authz.bfla", "attack.api.admin"], "/api/Users"),
    ("View another user's basket (GET /rest/basket/{id})", "access control", ["attack.api.bola"], "/rest/basket"),
    ("Open redirect with allow-list bypass (/redirect?to=)", "GET parameter", ["attack.inject.redirect"], "/redirect"),
    ("DOM XSS in search (#/search?q=)", "browser", ["attack.inject.xss", "attack.inject.dom_xss"], "search"),
    ("Reflected XSS in order tracking (#/track-result?id=)", "browser", ["attack.inject.xss", "attack.inject.dom_xss"], "track"),
    ("Exposed confidential files in /ftp", "exposed path", ["web.exposed.ftp", "web.exposed"], "ftp"),
    ("Exposed Prometheus metrics (/metrics)", "exposed path", ["web.exposed.metrics"], "metrics"),
    ("Exposed API documentation (/api-docs)", "exposed path", ["web.exposed.api-docs", "web.exposed.swagger"], "api-docs"),
    ("Exposed key directory (/encryptionkeys)", "exposed path", ["web.exposed.encryptionkeys"], "encryptionkeys"),
    ("Exposed access logs (/support/logs)", "exposed path", ["web.exposed.support"], "support/logs"),
    ("Stack traces / error details leaked", "errors", ["web.error_leak", "web.error"], ""),
    ("No Content-Security-Policy", "headers", ["web.header.csp"], ""),
    ("Missing rate limiting on login / password reset", "rate limit", ["web.ratelimit"], ""),
    ("Register as admin via extra JSON field (mass assignment on POST /api/Users)", "POST body", ["attack.authz.mass_assignment"], "/api/Users"),
    ("NoSQL injection in product reviews (PATCH body)", "POST body", ["attack.inject.nosql", "attack.inject.body_nosql"], "reviews"),
    ("Admin section reachable by ordinary user (/rest/admin/*)", "access control", ["attack.authz.bfla", "attack.api.admin"], "/rest/admin"),
    ("Vulnerable / outdated components (package.json.bak, known CVEs)", "versions", ["recon.version.vuln", "recon.version.exploited", "deps."], ""),
    ("Chatbot gives away a coupon / prompt injection", "AI", ["attack.ai."], ""),
]


def call(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=15).read())


def setup(folder):
    os.makedirs(folder, exist_ok=True)
    tokens = {}
    for u in ["alice.bench", "bob.bench"]:
        email = u + "@example.com"
        try:
            call("/api/Users", {"email": email, "password": "Bench-pass-123!", "passwordRepeat": "Bench-pass-123!",
                                "securityQuestion": {"id": 1}, "securityAnswer": "x"})
        except Exception:
            pass  # already registered
        tokens[u] = call("/rest/user/login", {"email": email, "password": "Bench-pass-123!"})["authentication"]["token"]
    with open(os.path.join(folder, "tokens.env"), "w") as f:
        f.write("export DANIELSECURITY_TOKEN_A=%s\n" % tokens["alice.bench"])
        f.write("export DANIELSECURITY_TOKEN_B=%s\n" % tokens["bob.bench"])
        f.write("export DANIELSECURITY_USER_A=alice.bench@example.com\nexport DANIELSECURITY_PASS_A='Bench-pass-123!'\n")
    here = os.path.dirname(os.path.abspath(__file__))
    p = json.load(open(os.path.join(here, "..", "demo", "projects.json")))[0]
    p.update({"name": "JuiceShop", "kind": "Website"})
    p["recon"] = {"enabled": True, "authorized": True, "certificateLogs": False, "javascript": True, "codeSearch": False,
                  "appBuild": False, "level": "Safe verification + test accounts", "maxHosts": 5, "domains": ["localhost"],
                  "testUserA": "", "testUserB": "",
                  "objectPaths": ["/rest/basket/{id}", "/api/Users/{id}", "/api/Cards/{id}", "/api/Addresss/{id}"],
                  "injection": True, "environment": "Staging copy (write-capable tests allowed)", "aiTests": True, "racePaths": []}
    p["aws"]["enabled"] = False
    p["endpoints"]["enabled"] = True
    p["endpoints"]["baseURLs"] = ["http://localhost:3000"]
    p["mobile"] = {"enabled": False, "ipaPath": ""}
    p["source"] = {"enabled": False, "folders": [], "dependencyCVEs": True}
    p["deep"] = {"prowler": False, "nuclei": False, "trivy": False}
    p["accounts"] = {"enabled": False}
    json.dump([p], open(os.path.join(folder, "projects.json"), "w"))
    print("ready:", folder)


def score(folder):
    reports = sorted(glob.glob(os.path.join(folder, "reports", "*", "*.json")))
    if not reports:
        sys.exit("no report - run the scan first")
    r = json.load(open(reports[-1]))
    fs = [f for f in r["findings"] if f["severity"] not in ("pass", "info")]
    ids = [f["checkID"] for f in fs]
    found = 0
    by_kind = {}
    for flaw, kind, prefixes, hint in GROUND_TRUTH:
        hit = next((f["checkID"] for f in fs if any(f["checkID"].startswith(p) for p in prefixes)
                    and hint.lower() in (f["resource"] + " " + f["title"]).lower()), None)
        found += hit is not None
        k = by_kind.setdefault(kind, [0, 0]); k[1] += 1; k[0] += hit is not None
        print(("FOUND   " if hit else "MISSED  ") + flaw + (f"   [{hit}]" if hit else f"   ({kind})"))
    print(f"\nRecall: {found}/{len(GROUND_TRUTH)} ({100 * found // len(GROUND_TRUTH)}%)")
    for k, (a, b) in sorted(by_kind.items()):
        print(f"  {k:15} {a}/{b}")
    other = sorted(set(ids))
    print(f"\nAll actionable check IDs reported ({len(other)}): " + ", ".join(other))


if __name__ == "__main__":
    {"setup": setup, "score": score}[sys.argv[1]](sys.argv[2])
