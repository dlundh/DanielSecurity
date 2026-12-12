# DanielSecurity

A security scanner for macOS (14+), written in SwiftUI, for my own apps, websites and AWS backends. It turns what it finds into a fix plan that a coding agent like Claude can work through.

![DanielSecurity: projects sidebar, security score, filters and a prioritized list of findings](docs/screenshot.png)

<sub>Screenshot rendered from made-up demo data with `Scripts/readme_screenshot.sh`.</sub>

Each **project** is something you want to keep secure: an iOS app, a website, an API, or a whole AWS backend. You choose which checks apply to each one. Everything runs on your Mac, and every check is read-only.

## What it checks

| Module | Coverage |
| --- | --- |
| **AWS** (via the AWS CLI) | IAM (root MFA and keys, users without MFA, old or unused keys, admin users, wildcard and PassRole policies, GitHub OIDC roles without a `sub` condition, Cognito guest roles) · S3 (public policies and ACLs, Block Public Access, TLS-only, CORS) · CloudTrail, GuardDuty (including live findings), Security Hub, Access Analyzer, Config · security groups (whether each is in use), IMDSv1, public EBS and RDS snapshots, RDS · Lambda (deprecated runtimes, secrets in environment variables found by entropy, public Function URLs, public policies) · API Gateway REST/HTTP/WebSocket routes without authorizers, WAF, logging, throttling · AppSync · Cognito pools and clients · DynamoDB · Secrets Manager · KMS · CloudFront · ALB · ECR · SNS/SQS · ACM · OpenSearch · Route 53 dangling records |
| **Websites & APIs** | TLS certificate expiry, TLS 1.0/1.1, HTTP→HTTPS redirect, HSTS/CSP/clickjacking/nosniff headers, cookie flags, version banners, mixed content, outdated jQuery/Bootstrap/AngularJS/Moment, CORS reflection, exposed `.env`, `.git`, `.vscode/sftp.json`, backups, database dumps, phpinfo, WordPress user list and XML-RPC, Swagger/GraphQL · **auth enforcement** on paths that must require login, **forged `alg=none` JWTs**, stack-trace leakage, excessive data exposure, JWT lifetime, optional rate-limit probe |
| **DNS & email** | SPF (missing, multiple, `+all`), DMARC (missing, `p=none`), CAA, dangling CNAMEs to 25 takeover-prone services |
| **iOS app** (.ipa / .xcarchive / .app) | App Transport Security exceptions, URL schemes, file sharing, permissions, Mach-O PIE, stack canaries and encryption, insecure APIs, embedded secrets, Amplify/Cognito config, bundled keys, privacy manifest, provisioning profile |
| **Source code** | Hard-coded secrets (AWS, Stripe, OpenAI, Anthropic, GitHub, Slack, SendGrid, database URLs, JWTs…), including whether they're committed to git · risky patterns in Swift, JS/TS, Python, PHP, C# and infrastructure code (minified and vendored files are skipped) · `.gitignore` hygiene |
| **Dependencies** | Live CVE and malicious-package lookup on OSV.dev for SwiftPM, npm, yarn, pip, Pipfile, NuGet, RubyGems and Composer |
| **Deep scan** (optional) | Prowler (500+ AWS checks), Nuclei (CVE templates updated daily) and Trivy (infrastructure code and secrets), if installed: `brew install prowler nuclei trivy` |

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

**Export → Copy for Claude** (⇧⌘C) copies a ready-to-send prompt plus a fix plan built from the findings you've filtered to.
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
```

- `DANIELSECURITY_BEARER` sets a test-user access token for the CLI. In the app, the token is kept in your keychain.
- `DANIELSECURITY_HOME` points at a different data folder.

## How it's built

- `Sources/SecurityCore`: the scanning engine, Foundation only. AWS checks shell out to the AWS CLI through a non-blocking process runner that caps how many run at once. HTTP checks use URLSession, TLS checks use the Security framework and `openssl s_client`, and DNS checks use `dig`.
- `Sources/DanielSecurity`: the SwiftUI app and the headless CLI.

Data lives in `~/Library/Application Support/DanielSecurity`: `projects.json`, `decisions/` and `reports/`.

Only scan systems you own or are authorised to test.
