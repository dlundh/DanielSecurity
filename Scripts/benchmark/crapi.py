#!/usr/bin/env python3
"""Benchmark DanielSecurity against OWASP crAPI (completely ridiculous API - a deliberately vulnerable API-first app).

    git clone --depth 1 https://github.com/OWASP/crAPI /tmp/crapi
    (cd /tmp/crapi/deploy/docker && LISTEN_IP=127.0.0.1 docker compose -f docker-compose.yml --compatibility up -d)
    python3 Scripts/benchmark/crapi.py setup  <data-folder>      # two test users + a project
    source <data-folder>/tokens.env
    DANIELSECURITY_HOME=<data-folder> DanielSecurity --scan crAPI
    python3 Scripts/benchmark/crapi.py score  <data-folder>
    (cd /tmp/crapi/deploy/docker && docker compose down -v)      # clean up

Ground truth: crAPI's published challenges that a black-box scanner with two accounts can find.
Challenges that need email access (Mailhog), a human (video/coupon business logic) or chaining by hand aren't counted.
"""
import glob, json, os, sys, urllib.request

BASE = "http://127.0.0.1:8888"

# (flaw, kind, check-ID prefixes, text that must appear in the finding's resource or title)
GROUND_TRUTH = [
    ("BOLA: another user's vehicle location (GET /identity/api/v2/vehicle/{id}/location)", "authorization", ["attack.api.bola", "attack.bola", "attack.access"], "vehicle"),
    ("BOLA: another user's mechanic report (GET /workshop/api/mechanic/mechanic_report?report_id=)", "authorization", ["attack.api.bola", "attack.bola", "attack.access", "attack.idor"], "mechanic_report"),
    ("Excessive data exposure: community posts leak other users' email/vehicle IDs", "data exposure", ["attack.api.excessive_data", "attack.api.pii", "attack.exposure"], "community"),
    ("BFLA: delete/manage other users' videos via admin API (/identity/api/v2/admin/videos)", "authorization", ["attack.api.admin", "attack.access", "attack.bfla"], "admin"),
    ("Mass assignment: order quantity/status changeable (PUT /workshop/api/shop/orders/{id})", "mass assignment", ["attack.mass", "attack.logic"], "orders"),
    ("Mass assignment: video conversion_params (PUT /identity/api/v2/user/videos/{id})", "mass assignment", ["attack.mass"], "videos"),
    ("SSRF: contact mechanic forwards to any mechanic_api URL", "injection", ["attack.inject.ssrf", "attack.inject.body_ssrf"], "contact_mechanic"),
    ("NoSQL injection: validate coupon (POST /community/api/v2/coupon/validate-coupon)", "injection", ["attack.inject.nosql", "attack.inject.body_nosql"], "coupon"),
    ("SQL injection: apply coupon (POST /workshop/api/shop/apply_coupon)", "injection", ["attack.inject.sqli", "attack.inject.body_sqli"], "coupon"),
    ("Negative quantity order refunds money (POST /workshop/api/shop/orders)", "business logic", ["attack.logic.negative"], "orders"),
    ("JWT: algorithm confusion / weak validation", "tokens", ["attack.token", "attack.jwt"], ""),
    ("No rate limit on OTP check (POST /identity/api/auth/v3/check-otp)", "rate limit", ["web.ratelimit", "attack.ratelimit"], "otp"),
]


def call(path, body=None, token=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{}")


def setup(folder):
    os.makedirs(folder, exist_ok=True)
    tokens = {}
    for i, u in enumerate(["alice.bench", "bob.bench"]):
        email = u + "@example.com"
        try:
            call("/identity/api/auth/signup", {"name": u, "email": email, "number": "55500000%02d" % i, "password": "Bench-pass-123!"})
        except Exception:
            pass  # already registered
        tokens[u] = call("/identity/api/auth/login", {"email": email, "password": "Bench-pass-123!"})["token"]
    with open(os.path.join(folder, "tokens.env"), "w") as f:
        f.write("export DANIELSECURITY_TOKEN_A=%s\n" % tokens["alice.bench"])
        f.write("export DANIELSECURITY_TOKEN_B=%s\n" % tokens["bob.bench"])
        f.write("export DANIELSECURITY_USER_A=alice.bench@example.com\nexport DANIELSECURITY_PASS_A='Bench-pass-123!'\n")
    here = os.path.dirname(os.path.abspath(__file__))
    p = json.load(open(os.path.join(here, "..", "demo", "projects.json")))[0]
    p.update({"name": "crAPI", "kind": "Website"})
    p["recon"] = {"enabled": True, "authorized": True, "certificateLogs": False, "javascript": True, "codeSearch": False,
                  "appBuild": False, "level": "Safe verification + test accounts", "maxHosts": 5, "domains": ["localhost"],
                  "testUserA": "", "testUserB": "",
                  "objectPaths": ["/identity/api/v2/vehicle/{id}/location", "/workshop/api/mechanic/mechanic_report?report_id={id}",
                                  "/workshop/api/shop/orders/{id}", "/identity/api/v2/user/videos/{id}"],
                  "injection": True, "environment": "Staging copy (write-capable tests allowed)", "aiTests": False,
                  "racePaths": [], "crawl": True}
    p["aws"]["enabled"] = False
    p["endpoints"]["enabled"] = True
    p["endpoints"]["baseURLs"] = ["http://localhost:8888"]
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
    found, by_kind = 0, {}
    for flaw, kind, prefixes, hint in GROUND_TRUTH:
        hit = next((f["checkID"] for f in fs if any(f["checkID"].startswith(p) for p in prefixes)
                    and hint.lower() in (f["resource"] + " " + f["title"]).lower()), None)
        found += hit is not None
        k = by_kind.setdefault(kind, [0, 0]); k[1] += 1; k[0] += hit is not None
        print(("FOUND   " if hit else "MISSED  ") + flaw + (f"   [{hit}]" if hit else f"   ({kind})"))
    print(f"\nRecall: {found}/{len(GROUND_TRUTH)} ({100 * found // len(GROUND_TRUTH)}%)")
    for k, (a, b) in sorted(by_kind.items()):
        print(f"  {k:15} {a}/{b}")
    print("\nAll actionable check IDs reported: " + ", ".join(sorted({f["checkID"] for f in fs})))


if __name__ == "__main__":
    {"setup": setup, "score": score}[sys.argv[1]](sys.argv[2])
