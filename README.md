# DanielSecurity

A security scanner for macOS (14+), written in SwiftUI, that looks at your apps, websites and backends **the way an attacker does**. It starts from nothing but my domains and public app build, maps everything an outsider can find, then safely tries the things an attacker would. It then tells the result as **attack scenarios**: step-by-step stories of how someone would get into an account, your data or your AWS account, with each step marked as working, blocked or untested, and the one fix that breaks the chain. The results become a fix plan a coding agent like Claude can work through.

![DanielSecurity: attack scenarios for a demo app, each a numbered chain of steps marked works, blocked or untested, with the step to fix highlighted](docs/screenshot.png)

<sub>Screenshot rendered from made-up demo data with `Scripts/readme_screenshot.sh`.</sub>

## How it works

**1. Discover (passive).** It builds the map an attacker would build:
- **Subdomains** from certificate-transparency logs: forgotten staging, admin and old hosts.
- **Where each host runs:** DNS and published cloud IP ranges (AWS services, Cloudflare, Vercel, Netlify, Azure, Google…), plus HTTP fingerprints (CloudFront, Next.js/OpenNext, WordPress, IIS…).
- **Your sites' JavaScript bundles:** API endpoints and routes, Cognito pool and client IDs, AppSync keys, S3 buckets, Firebase and Supabase configs, and leaked keys.
- **Your iOS app build:** the same, extracted from config files and the compiled binary's strings, just as someone who downloads your app can.
- **Public GitHub code:** files that mention your domains or exact IDs, and any secrets in them.

**2. Verify (safe, read-only, opt-in per project).** It uses what it found exactly as an attacker would:
- **Cognito identity pool:** trades the pool ID for guest AWS credentials, then checks what they can read (S3, DynamoDB rows, the user list, secrets, Lambda…).
- **Cognito user pools:** whether login errors reveal which accounts exist, and whether sign-up is open (only in test-account mode, because that probe can create a user).
- **Discovered APIs:** calls every route found, plus common route names, without logging in. It flags data returned with no login, and APIs that accept a **forged unsigned JWT**.
- **WebSocket APIs:** whether they accept connections without a login.
- **S3 buckets:** whether they can be listed anonymously, or are referenced but **unclaimed**, so anyone could register them.
- **Subdomain takeovers:** dangling CNAMEs and the "not found" pages of S3, GitHub Pages, Heroku, Vercel, Netlify and Azure.
- **AppSync:** what a public API key can introspect and read.
- **Firebase:** Realtime Database, Firestore and Storage reachable without a login.
- **Supabase:** tables readable with the anon key (missing row-level security).
- **Leaked keys:** checked with the provider's read-only "who am I" call (AWS, Stripe, GitHub, OpenAI, Anthropic, Slack, SendGrid).

**Injection testing (detection-only).** Every parameter it can find — from your JavaScript, app build, GET forms, and routes that answer without a login — gets probes with unique random markers. A flaw is reported only when the response proves it:
- **reflected XSS:** a random tag comes back unencoded in HTML
- **template injection:** unique arithmetic gets computed
- **SQL injection:** database error signatures, or a repeated, stable difference between `1 AND 1=1` and `1 AND 1=2`. It never uses `OR 1=1`, which can touch every row if the input reaches an UPDATE or DELETE.
- **NoSQL operator injection:** `param[$ne]=` returns other users' records
- **path traversal:** a system file's signature comes back
- **open redirect and CRLF header injection**
- **in-band SSRF:** cloud metadata comes back
- **Host-header poisoning:** a spoofed host appears in links

If Nuclei is installed, its DAST templates add blind cases (blind SSRF and injection) with out-of-band callbacks. Intrusive and denial-of-service templates are always excluded, and time-based ones are excluded in production.

**Access-control bypasses.** On every route that requires a login, it tries the classic 403 bypasses: case, trailing slash, `;`, `%2f`, `..;/`, `.json`, HEAD instead of GET, `X-Original-URL`/`X-Rewrite-URL`, and internal-IP headers.

**Sign-in flows.** Password-reset enumeration (using a made-up email, so nothing is sent), and OAuth / hosted-UI `redirect_uri` validation: does sign-in hand codes to someone else's site or to localhost? It also checks whether the implicit flow is enabled.

**3. Cross-user tests (optional, two test accounts).** It signs in as two ordinary test users and checks:
- whether user A can read user B's objects (BOLA/IDOR)
- whether A can reach admin routes
- whether A can rewrite its own privilege attributes (by writing back the same value)
- what a logged-in user's AWS role can do
- an **access matrix**: every route called as nobody, user A and user B, to find privileged functions an ordinary user can call and routes that ignore the login
- **forged tokens** against a route that needs a login:
  - the payload edited under the real signature
  - the signature stripped
  - **RS256→HS256 key confusion**, signed with your issuer's public JWKS key
  - `kid` path injection with an empty key
- **token lifetime**, and whether tokens still work after the user signs out. This signs out the test user only.
- **predictable IDs**
- **mass assignment** (`role=admin` in a profile update). This writes, so it only runs when the project's environment is set to a staging copy.

**4. Tell it as attack scenarios.** The **How They Get In** tab turns everything above into the plans a real attacker would follow, one per goal:
- use a key left in the app or site
- get AWS keys from the app's guest access, or from an ordinary sign-up
- act as anyone with a forged token
- read another user's data, or reach admin functions
- read the database or storage directly
- join live WebSocket sessions
- take over a subdomain
- break in with passwords leaked elsewhere
- phish users with email sent as your domain
- intercept logins on shared Wi-Fi
- hijack sessions through a script injection

Every step is marked from evidence:
- **Works:** the attacker gets through.
- **If:** it needs something outside the scan, such as a victim's click or another bug.
- **Blocked:** a defence held, with what the scan saw.
- **Not tested:** with what to switch on to test it.

The scenario's verdict follows from its steps: *Works now*, *Works if…*, *Blocked* or *Not tested*. The step that's cheapest to fix is marked **Break the chain here**. Where it's safe, a step also comes with a read-only command, so you can see it for yourself. Blocked scenarios stay listed too, so you can see which defences held. When the optional inside view is on, its findings fill in steps an outsider can't see, such as whether MFA or Cognito threat protection would stop a login.

**Rules it follows:**
- It never uses your own cloud credentials. Outsider calls run unsigned, or with credentials an outsider obtained.
- In production it's read-only: GET, list and describe calls with tiny limits, and injection probes are detection-only GETs. It reports field *names*, never record values. Tests that write (mass assignment) run only when a project's environment is set to a staging copy.
- It doesn't guess passwords. The only login attempts are one for a made-up user and your own test accounts.
- Active tests run only after you confirm you own the targets.

It also runs **hardening checks** on every discovered site: TLS, headers, cookies, CORS, exposed files, outdated libraries, error leakage, login pages served over HTTP, and DNS/email (SPF, DMARC, CAA). The old **inside view** of AWS (read-only checks with your CLI credentials) stays available as an optional step, to explain the root cause of an attack path.

**AWS privilege-escalation graph (inside view).** With the optional inside view on, it reads the account's IAM in one read-only call and builds a graph of every principal. Edges are the known escalation techniques:
- `iam:PassRole` with Lambda, EC2, ECS, CloudFormation, Glue, CodeBuild or SageMaker
- `CreatePolicyVersion`, and attaching or putting policies on itself
- `AddUserToGroup`
- `CreateAccessKey` or login profiles on other users
- `UpdateAssumeRolePolicy`, `AssumeRole` trust
- `UpdateFunctionCode`, `ssm:SendCommand`

A shortest-path search then runs from every foothold an attacker can get to "administrator of the account": Cognito guest and logged-in roles, GitHub Actions roles, roles trusting `*`, Lambda and EC2 roles, and leaked user keys. When the attacker's view has already shown the foothold is reachable (for example, guest keys are handed out), the scenario shows the full chain from outside to admin.

**Known-exploited software.** Versions are read from outside: Server and X-Powered-By headers, WordPress generator tags and asset versions, and Next.js/React versions from the JavaScript bundles. They're checked against:
- OSV advisories for npm packages
- WordPress.org's own stable-check
- WPVulnerability and the WordPress.org directory, for WordPress plugins and themes
- endoflife.date (PHP, nginx, Apache, Drupal)
- CISA's Known Exploited Vulnerabilities catalogue, so "attackers are using this right now" stands out

**WordPress plugins and themes.** On WordPress sites the scan lists the plugins and themes an outsider can see, with their versions:
- Found through asset URLs on the home page and up to six linked pages, generator tags and comments, and REST API namespaces. It doesn't guess plugin names, so plugins that leave no trace on public pages aren't listed.
- Versions come from what the plugin prints itself, its `readme.txt`, or a theme's `style.css` (child themes lead to their parent). If only an asset's `?ver=` is visible, the version is marked as a guess and never rates above medium.
- Results appear in a table on the Findings and Attack Surface tabs, worst first, with each vulnerability under its plugin.
- Flags known vulnerabilities (critical if CISA lists them as exploited), out-of-date versions, plugins withdrawn from WordPress.org, and ones with no update in two years. The feeds are sent the plugin's slug only, never your host name or version.

A read-only probe tests the Next.js middleware authorization bypass (`x-middleware-subrequest`).

**Accounts, supply chain & this Mac.** Most 2026 breaches used logins, not exploits. This section covers:
- **GitHub Actions:** pwn requests (`pull_request_target` checking out PR code), script injection from issue/PR titles, tag-pinned third-party actions, workflow token permissions, worm markers.
- **npm:** dependencies that run install scripts, `ignore-scripts`, committed tokens, publishing without trusted publishing.
- **GitHub, through your `gh` login (read-only):** 2FA, installed apps and how many repos they can write to, old SSH keys, deploy keys, default workflow token, branch protection, secret scanning.
- **This Mac (names and locations only):** plaintext npm tokens, long-lived AWS keys, MCP servers in AI tools that download the latest npm package on every launch.
- **Your domains:** registrar transfer lock, expiry and DNSSEC (RDAP), and infostealer exposure counts (Hudson Rock's public lookup).
- **A checklist** for accounts that can't be checked automatically, such as your registrar, Apple Developer, Stripe, and Google or Microsoft admin.

**Connected vendors and AI cost.**
- With the inside view on: AWS roles that other accounts (vendors) can assume, with when each was last used, and app-facing roles that can run Bedrock models on your bill.
- Opt-in: AI and chat endpoints are probed for use without a login and for leaking their system prompt. This sends a few short messages.

**Edge attacks.**
- Exposed admin panels such as WordPress, Plesk, cPanel, phpMyAdmin, Webmin and Tomcat. It only fetches them and never tries a password.
- Web cache deception, with a test account.
- Unkeyed-header cache poisoning, on unique cache-buster URLs only.
- **Staging only:** HTTP request smuggling timing probes (CL.TE / TE.CL), and race conditions on actions you list that must succeed only once (sent 15 times at once).

**Browser crawl.** A hidden browser (Apple's WebKit, nothing to install) visits up to 30 pages and the app's own client-side routes. With a test account's username and password it signs in through the app's own form first, so it sees the signed-in app. It records every request the web app makes, including request bodies, and types a harmless word into search boxes. It never clicks buttons or submits forms other than search and sign-in. Without test credentials it makes one sign-in attempt with a made-up account, so the login request can be tested too. It also tests DOM-based XSS by putting a marker payload in URL parameters and checking whether the page itself runs it. At most 4 minutes per site.

**Request bodies.** Bodies come from the browser crawl and from published OpenAPI/Swagger specs (example bodies are generated from the schema). Each field is tested for SQL errors, NoSQL operators (`{"$ne":null}`), template injection, path traversal and SSRF. GraphQL documents are never changed, only their variables.
- Production: only requests that look read-only (login, search, lookup, validate, track).
- Staging: also requests that change data, negative quantities and amounts, and the classic `' OR 1=1--` login bypass (on a made-up account).
- DELETE is never sent.

**Self-test.** `DanielSecurity --selftest` checks the escalation graph against IAM fixtures, the JWT key-confusion encoder, and loading of old reports. To also check every injection and bypass detector, run it against the bundled, deliberately vulnerable local server:

```bash
python3 Scripts/vulnerable_server.py 48765 &
$APP --selftest http://127.0.0.1:48765      # 59 checks: each detector must fire on its vulnerable case and stay quiet on its safe twin
```

Add `--feeds` to also check that the live WordPress feeds still answer in the expected format.

**Benchmark.** DanielSecurity is measured against OWASP Juice Shop, a deliberately vulnerable shop with published flaws, using `Scripts/benchmark/juiceshop.py`. The ground truth is 22 flaws a scanner with two user accounts could find in principle. Current result: **17/22 (77%)**, up from 15/22 before the browser crawl and request-body testing.

| Area | Found |
|---|---|
| Exposed files and directories | 5/5 |
| Access control: BOLA, function-level, admin config without login | 3/3 |
| Forged tokens: alg=none, RS256→HS256 with the exposed public key | 2/2 |
| GET-parameter injection: SQL in search, open redirect with allow-list bypass | 2/2 |
| Errors and headers | 2/2 |
| Request bodies: SQL injection in login (plus login bypass on staging), mass assignment at sign-up | 2/3 |
| XSS that only happens in the browser: DOM XSS in search | 1/2 |
| Rate limiting (an opt-in probe), outdated components in downloadable files, chatbot | 0/3 |

Still missed: XSS on the order-tracking page, NoSQL injection in review edits (needs a write the crawler doesn't make), rate limiting, outdated components in a downloadable backup file, and the chatbot.

A second benchmark, OWASP crAPI (`Scripts/benchmark/crapi.py`, 12 API flaws), scores **2/12**: another user's vehicle location, and community posts leaking other users' emails. It also finds one real flaw that isn't on that list: user A can read other users' orders. Most of the rest need actions DanielSecurity deliberately doesn't take: deleting other users' videos, editing orders, contacting a mechanic, or redeeming coupons.

**Cross-user tests from the signed-in crawl.** The GET requests the app really makes, including their query strings, feed the cross-user tests alongside routes mined from the JavaScript (including placeholder routes like `/vehicle/<carId>/location`).
- IDs that appear in user A's responses but aren't A's (from feeds, lists and comments) are swapped into ID slots. So are small numbers for numeric IDs.
- It's a leak if the response comes back with someone else's email address.
- Endpoints that hand an ordinary user other people's email addresses are reported as excessive data exposure.
- All of these are GET requests made with your own test account.

```bash
docker run -d --name ds-juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python3 Scripts/benchmark/juiceshop.py setup /tmp/ds-bench && source /tmp/ds-bench/tokens.env
DANIELSECURITY_HOME=/tmp/ds-bench $APP --scan JuiceShop && python3 Scripts/benchmark/juiceshop.py score /tmp/ds-bench
```

**What it can't replace.** A good human pen test still finds business-logic flaws, such as abusing tips, refunds or race conditions in ways nobody designed for, plus creative multi-step chains. It also gives you an independent report you can hand to customers or auditors. DanielSecurity covers the systematic part every week, so a pen tester finds far less when you do need one.

## What it checks

| Module | Coverage |
| --- | --- |
| **Attacker's view** | Everything above: discovery, attack surface map, safe verification, attack paths, cross-user tests |
| **Inside view: AWS** (optional, your CLI credentials) | IAM (root MFA and keys, users without MFA, old or unused keys, admin users, wildcard and PassRole policies, GitHub OIDC roles without a `sub` condition, Cognito guest roles) · S3 (public policies and ACLs, Block Public Access, TLS-only, CORS) · CloudTrail, GuardDuty (including live findings), Security Hub, Access Analyzer, Config · security groups (whether each is in use), IMDSv1, public EBS and RDS snapshots, RDS · Lambda (deprecated runtimes, secrets in environment variables found by entropy, public Function URLs, public policies) · API Gateway REST/HTTP/WebSocket routes without authorizers, WAF, logging, throttling · AppSync · Cognito pools and clients · DynamoDB · Secrets Manager · KMS · CloudFront · ALB · ECR · SNS/SQS · ACM · OpenSearch · Route 53 dangling records |
| **Websites & APIs** | TLS certificate expiry, TLS 1.0/1.1, HTTP→HTTPS redirect, HSTS/CSP/clickjacking/nosniff headers, cookie flags, version banners, mixed content, outdated jQuery/Bootstrap/AngularJS/Moment, CORS reflection, exposed `.env`, `.git`, `.vscode/sftp.json`, backups, database dumps, phpinfo, WordPress user list and XML-RPC, Swagger/GraphQL · **auth enforcement** on paths that must require login, **forged `alg=none` JWTs**, stack-trace leakage, excessive data exposure, JWT lifetime, optional rate-limit probe |
| **DNS & email** | SPF (missing, multiple, `+all`), DMARC (missing, `p=none`), CAA, dangling CNAMEs to 25 takeover-prone services |
| **iOS app** (.ipa / .xcarchive / .app) | App Transport Security exceptions, URL schemes, file sharing, permissions, Mach-O PIE, stack canaries and encryption, insecure APIs, embedded secrets, Amplify/Cognito config, bundled keys, privacy manifest, provisioning profile |
| **Source code** | Hard-coded secrets (AWS, Stripe, OpenAI, Anthropic, GitHub, Slack, SendGrid, database URLs, JWTs…), including whether they're committed to git · risky patterns in Swift, JS/TS, Python, PHP, C# and infrastructure code (minified and vendored files are skipped) · `.gitignore` hygiene |
| **Dependencies** | Live CVE and malicious-package lookup on OSV.dev for SwiftPM, npm, yarn, pip, Pipfile, NuGet, RubyGems and Composer |
| **Deep scan** (optional) | Prowler (500+ AWS checks), Nuclei (CVE templates updated daily) and Trivy (infrastructure code and secrets), if installed: `brew install prowler nuclei trivy` |

## Live attack mode (test your monitoring)

The **Run ▾ → Live attack** menu (or `--attack` on the CLI) runs the same read-only checks, but **without identifying as DanielSecurity**, so you can watch your own monitoring — CloudWatch, GuardDuty, a WAF, access logs — and see what it catches while you try to react.

- **Blends in:** no `DanielSecurity` User-Agent. Each request uses an ordinary, rotating client string (desktop and mobile browsers, an app networking stack). The probe email and the forged `alg=none` token use a random handle instead of anything that says "DanielSecurity". Calls made with guest/stolen AWS credentials go through the AWS CLI, exactly as a real attacker's would.
- **Realistic pace** spreads requests out and unevenly, so it looks like a careful attacker and gives you time to respond; **Fast** is a loud burst.
- **A live timeline** shows every request as it goes out — time, method, host, path, response — so you can line it up against what your monitoring shows. It's saved with the scan (**Attack activity**, exportable as CSV) so you can compare afterward what you sent against what actually alerted.
- Still **read-only and safe**: it changes only how requests look and how fast they go, never what is sent. Requires that you've ticked "I own these domains…" first.

```bash
$APP --scan MyApp --attack realistic --export timeline --out timeline.csv
```

## Shared AWS accounts

If one AWS account runs several projects, list each project's resource patterns in its settings, for example `myapp*` and `stack=MyApp*`. Patterns are matched against resource names and the owning CloudFormation / CDK / SAM / SST stack. Findings are then labelled as one of three:
- **this project**
- **Shared account**: root, CloudTrail, GuardDuty, account-wide Block Public Access
- **Other projects**: hidden by default, left out of the score, never exported. Their resources also skip the slower per-resource checks.

## Decisions

Mark any finding as a **False positive** or **Accept risk**, with a reason. Decided findings don't count toward the score, and fix plans list them as "do not change". A coding agent can record decisions too, in `<repo>/.danielsecurity/suppressions.json`, so you can review them in pull requests:

```json
{"suppressions": [{"check_id": "aws.apigw.v2_no_auth", "resource": "*webhooks*", "kind": "accepted",
  "reason": "Stripe webhook is verified by signature", "by": "agent", "date": "2026-12-10"}]}
```

## Handing fixes to Claude

**Export → Copy for Claude** (⇧⌘C) copies a ready-to-send prompt plus a fix plan built from the findings you've filtered to. The plan opens with **How an attacker gets in**: every working scenario step by step, with the fix that breaks it linked to its task. After that come what an attacker can see, then the tasks, with attack paths first. Each scenario card also has its own **Copy for Claude** button.
- **Tasks:** numbered (SEC-001…), each with a priority, exact locations, the required fix and a "done when" re-scan check.
- **Grouping:** by where the fix lives (app code, backend, cloud infrastructure, web config, DNS).
- **Rules for the agent:**
  - check ownership first
  - make infrastructure changes in code
  - don't break shipped app versions
  - confirm the finding is real
  - record decisions
- **HUMAN ACTION:** marks steps the agent can't do, like rotating a leaked key.

You can also save `FIX_PLAN.md`, a Markdown report or a JSON task list.

## Build

```bash
./build.sh            # builds build/DanielSecurity.app
./build.sh --install  # copies it to /Applications and launches it
```

The AWS checks need the AWS CLI (`brew install awscli`) configured with a profile. Ideally that identity has only the **SecurityAudit** and **ViewOnlyAccess** managed policies.

## Command line (CI and scheduled runs)

```bash
APP=/Applications/DanielSecurity.app/Contents/MacOS/DanielSecurity
$APP --list
$APP --scan MyApp --export fixplan --out FIX_PLAN.md --fail-on high   # exits 1 if anything open is high or worse
$APP --scenarios MyApp                                                  # how an attacker gets in, from the latest scan
```

- `DANIELSECURITY_TOKEN_A` / `DANIELSECURITY_TOKEN_B` set the test accounts' tokens for the CLI, and `DANIELSECURITY_BEARER` sets a single test token for the endpoint checks. In the app, passwords and tokens are kept in your keychain.
- `DANIELSECURITY_HOME` points at a different data folder.

## How it's built

- `Sources/SecurityCore`: the scanning engine, Foundation only. `Recon.swift` handles discovery and fingerprinting, `Attacks.swift` handles safe verification and the test-account checks (recording every attempt, including the ones that are stopped), and `Scenarios.swift` turns a report into attack scenarios. AWS checks shell out to the AWS CLI through a non-blocking process runner that caps how many run at once. HTTP checks use URLSession, TLS checks use the Security framework and `openssl s_client`, and DNS checks use `dig`.
- `Sources/DanielSecurity`: the SwiftUI app and the headless CLI.

Data lives in `~/Library/Application Support/DanielSecurity`: `projects.json`, `decisions/` and `reports/`.

Only scan systems you own or are authorised to test.
