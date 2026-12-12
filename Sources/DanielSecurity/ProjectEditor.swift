import SwiftUI
import SecurityCore

struct ProjectEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State var project: Project
    let isNew: Bool
    @State private var token = ""
    @State private var passA = ""
    @State private var tokenA = ""
    @State private var passB = ""
    @State private var tokenB = ""
    @State private var profiles: [String] = []
    private let tools = DeepScan.available
    private let hasAWSCLI = Shell.which("aws") != nil

    init(project: Project, isNew: Bool) {
        _project = State(initialValue: project)
        self.isNew = isNew
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                general
                recon
                if project.recon.level == .testAccounts { testAccounts }
                accounts
                aws
                endpoints
                mobile
                source
                deep
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                if !isNew {
                    Text("Changing scope or folders re-applies to past scans immediately.").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(isNew ? "Create Project" : "Save") { save(scan: false) }
                    .disabled(project.name.trimmingCharacters(in: .whitespaces).isEmpty)
                Button(isNew ? "Create & Scan" : "Save & Scan") { save(scan: true) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(project.name.trimmingCharacters(in: .whitespaces).isEmpty || project.enabledModules.isEmpty)
            }
            .padding(16)
        }
        .frame(width: 660, height: 760)
        .onAppear {
            profiles = AWSProfiles.list()
            token = Keychain.load(project.id) ?? ""
            passA = Keychain.get(project.id, "A-password"); tokenA = Keychain.get(project.id, "A-token")
            passB = Keychain.get(project.id, "B-password"); tokenB = Keychain.get(project.id, "B-token")
        }
    }

    func save(scan: Bool) {
        project.name = project.name.trimmingCharacters(in: .whitespaces)
        Keychain.save(project.id, token.trimmingCharacters(in: .whitespacesAndNewlines))
        Keychain.set(project.id, "A-password", passA); Keychain.set(project.id, "A-token", tokenA.trimmingCharacters(in: .whitespacesAndNewlines))
        Keychain.set(project.id, "B-password", passB); Keychain.set(project.id, "B-token", tokenB.trimmingCharacters(in: .whitespacesAndNewlines))
        model.save(project)
        dismiss()
        if scan { model.scan(project.id) }
    }

    // MARK: sections

    var general: some View {
        Section {
            TextField("Name", text: $project.name, prompt: Text("e.g. MyApp, example.com"))
            Picker("Type", selection: $project.kind) {
                ForEach(Project.Kind.allCases, id: \.self) { k in Label(k.rawValue, systemImage: k.symbol).tag(k) }
            }
        } header: {
            Text(isNew ? "New project" : "Project")
        } footer: {
            Text("A project is anything you want to keep secure: an iOS app, a website, an API or a backend. DanielSecurity looks at it the way an attacker would: starting from your domains and public app build, with no inside access.")
        }
    }

    var recon: some View {
        Section {
            Toggle("Map and test the attack surface", isOn: $project.recon.enabled)
            if project.recon.enabled {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Domains you own (one per line)")
                    LinesEditor(items: $project.recon.domains, placeholder: "example.com\nexample.app", height: 52)
                }
                Toggle("Find subdomains in certificate logs", isOn: $project.recon.certificateLogs)
                Toggle("Mine your sites' JavaScript for endpoints, IDs and keys", isOn: $project.recon.javascript)
                Toggle("Search public GitHub code for your domains and IDs", isOn: $project.recon.codeSearch)
                HStack {
                    Toggle("Read the iOS app build", isOn: $project.recon.appBuild)
                    if project.recon.appBuild {
                        TextField("", text: $project.mobile.ipaPath, prompt: Text(".ipa / .xcarchive"))
                        Button("Choose…") { if let p = choosePath(directories: false, types: ["ipa", "xcarchive", "app"]) { project.mobile.ipaPath = p } }
                    }
                }
                Picker("When something is found", selection: $project.recon.level) {
                    Text("Only observe").tag(Project.Recon.Level.passive)
                    Text("Try it, read-only (safe verification)").tag(Project.Recon.Level.safe)
                    Text("Safe verification + two test accounts").tag(Project.Recon.Level.testAccounts)
                }
                if project.recon.level != .passive {
                    Toggle(isOn: $project.recon.injection) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Test inputs for injection (XSS, SQL, NoSQL, template, traversal, redirect, SSRF)")
                            Text("Detection-only GET probes with unique markers. Blind cases use Nuclei if installed.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Picker("Environment", selection: $project.recon.environment) {
                        ForEach(Project.Recon.Environment.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Toggle(isOn: $project.recon.crawl) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Browse the site in a hidden browser")
                            Text("Finds the requests your web app really makes (and their bodies) and tests DOM-based XSS. Never clicks buttons or submits forms other than search.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Toggle(isOn: $project.recon.aiTests) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Test AI / chat endpoints")
                            Text("Sends 2-3 short messages to each one found: costs a few tokens and may appear in chat history.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if project.recon.environment == .staging && project.recon.level == .testAccounts {
                        LabeledContent("Race-condition actions") {
                            LinesEditor(items: $project.recon.racePaths, placeholder: "POST /api/vouchers/redeem {\"code\":\"TEST1\"}", height: 52)
                        }
                        Text("Actions that must only succeed once. Each is sent 15 times at once as test user A.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle(isOn: $project.recon.authorized) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("I own these domains and apps, or am authorised to test them")
                        Text("Required before anything beyond passive observation runs.").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Text("Attacker's view")
        } footer: {
            if project.recon.enabled {
                Text("Safe verification uses what it finds the way an attacker would - e.g. trading a Cognito identity pool ID for guest AWS keys and seeing what they can read, checking open sign-up, calling APIs without a login, listing buckets, validating leaked keys. It is read-only: no password guessing, nothing created or changed. It never uses your own AWS credentials.")
            }
        }
    }

    var accounts: some View {
        Section {
            Toggle("Check accounts, build pipelines and dependencies", isOn: $project.accounts.enabled)
            if project.accounts.enabled {
                Toggle(isOn: $project.accounts.thisMac) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Check this Mac for tokens worms steal")
                        Text("npm and AWS tokens on disk, MCP servers in AI tools. Names and locations only - never values.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle(isOn: $project.accounts.leakedLogins) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Check domains for stolen logins and hijack risk")
                        Text("Infostealer exposure counts (Hudson Rock), registrar lock, expiry and DNSSEC.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                LabeledContent("GitHub repos") {
                    LinesEditor(items: $project.accounts.githubRepos, placeholder: "owner/repo", height: 40)
                }
            }
        } header: {
            Text("Accounts, supply chain & this Mac")
        } footer: {
            if project.accounts.enabled {
                Text("Repos in Source folders are added automatically. GitHub checks use your `gh` login, read-only: 2FA, installed apps, keys, workflow permissions, branch protection, secret scanning.")
            }
        }
    }

    var testAccounts: some View {
        Section {
            accountRow("A", $project.recon.testUserA, $passA, $tokenA)
            accountRow("B", $project.recon.testUserB, $passB, $tokenB)
            VStack(alignment: .leading, spacing: 4) {
                Text("Object paths to test across users (optional)")
                LinesEditor(items: $project.recon.objectPaths, placeholder: "/users/{id}\n/posts/{postId}", height: 52)
            }
        } header: {
            Text("Test accounts")
        } footer: {
            Text("Create two ordinary users in your app, each with a little data. DanielSecurity signs in as both and checks whether A can read B's data, reach admin routes, or raise its own privileges (only same-value writes to A's own profile). Passwords and tokens are kept in your keychain. If your app only allows SRP sign-in, paste a token instead.")
        }
    }

    func accountRow(_ label: String, _ user: Binding<String>, _ pass: Binding<String>, _ tok: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("User \(label)").font(.headline)
            HStack {
                TextField("Username / email", text: user)
                SecureField("Password", text: pass)
            }
            SecureField("…or ID/access token", text: tok)
        }
        .padding(.vertical, 2)
    }

    var aws: some View {
        Section {
            Toggle("Also check from inside my AWS account (optional)", isOn: $project.aws.enabled)
            if project.aws.enabled {
                if !hasAWSCLI {
                    Label("AWS CLI not found. Install it with `brew install awscli`.", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                HStack {
                    TextField("Profile", text: $project.aws.profile, prompt: Text("default"))
                    if !profiles.isEmpty {
                        Menu("Pick") {
                            Button("default") { project.aws.profile = "" }
                            ForEach(profiles, id: \.self) { p in Button(p) { project.aws.profile = p } }
                        }
                        .fixedSize()
                    }
                }
                ListField(title: "Regions", items: $project.aws.regions, prompt: "us-east-1, us-west-2 (blank = all enabled)")
                VStack(alignment: .leading, spacing: 4) {
                    Text("This project's resources (one pattern per line)")
                    LinesEditor(items: $project.aws.scopePatterns, placeholder: "myapp*\nstack=MyApp*", height: 70)
                    Text("Only needed when the AWS account is shared with other projects. Matched against resource names and the owning CloudFormation / CDK / SAM / SST stack (`stack=MyApp*`). Non-matching resources show as \"Other projects\" and are left out of the score and fix plans. Leave blank if the account runs only this project.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("Inside view (optional)")
        } footer: {
            Text(project.aws.enabled
                 ? "Uses your AWS CLI credentials for read-only Describe/List/Get calls, to explain the root cause of attack paths and catch misconfigurations that aren't reachable yet. Best with an identity that has only SecurityAudit + ViewOnlyAccess."
                 : "Off: the scan sees only what an outsider can. Turn on to confirm root causes with your own read-only AWS access.")
        }
    }

    var endpoints: some View {
        Section {
            Toggle("Check websites & APIs", isOn: $project.endpoints.enabled)
            if project.endpoints.enabled {
                multiline("Base URLs", $project.endpoints.baseURLs, "https://api.example.com\nhttps://www.example.com", height: 58)
                multiline("Paths that must require login", $project.endpoints.authPaths, "/me\n/users/123\n/admin", height: 58,
                          note: "Checked to reject anonymous requests and forged (alg=none) tokens.")
                multiline("Public paths (optional)", $project.endpoints.publicPaths, "/health", height: 40)
                SecureField("Test-user access token (optional)", text: $token, prompt: Text("Stored in your keychain, never in project files"))
                Toggle("DNS & email checks (SPF, DMARC, CAA, dangling CNAMEs)", isOn: $project.endpoints.dnsChecks)
                Toggle("Rate-limit probe (sends a 60-request burst)", isOn: $project.endpoints.rateLimitProbe)
            }
        } header: {
            Text("Websites & APIs")
        }
    }

    var mobile: some View {
        Section {
            Toggle("Check the app build's hardening (ATS, binary protections, privacy manifest)", isOn: $project.mobile.enabled)
            if project.mobile.enabled {
                HStack {
                    TextField("IPA / .xcarchive / .app", text: $project.mobile.ipaPath, prompt: Text("~/Desktop/MyApp.ipa"))
                    Button("Choose…") {
                        if let p = choosePath(directories: false, types: ["ipa", "xcarchive", "app"]) { project.mobile.ipaPath = p }
                    }
                }
                Text("Export from Xcode (Ad Hoc / Development) or point at the .xcarchive. App Store downloads are encrypted.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            Text("iOS app")
        }
    }

    var source: some View {
        Section {
            Toggle("Scan source code", isOn: $project.source.enabled)
            if project.source.enabled {
                ForEach(project.source.folders.indices, id: \.self) { i in
                    HStack {
                        Image(systemName: "folder").foregroundStyle(.secondary)
                        Text(project.source.folders[i]).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button(role: .destructive) { project.source.folders.remove(at: i) } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                    }
                }
                Button("Add Folder…") {
                    if let p = choosePath(directories: true), !project.source.folders.contains(p) { project.source.folders.append(p) }
                }
                Toggle("Look up dependency vulnerabilities (OSV.dev)", isOn: $project.source.dependencyCVEs)
            }
        } header: {
            Text("Source code")
        } footer: {
            if project.source.enabled {
                Text("Finds hard-coded secrets, risky code (Swift, JS/TS, Python, PHP, C#, IaC) and vulnerable dependencies (SwiftPM, npm, yarn, pip, NuGet, Gems, Composer). Decisions your coding agent writes to <repo>/.danielsecurity/suppressions.json are picked up automatically. Only package names and versions are sent to OSV.dev.")
            }
        }
    }

    var deep: some View {
        Section {
            toolToggle("Prowler - 500+ AWS checks (10-30 min)", "prowler", $project.deep.prowler)
            toolToggle("Nuclei - daily-updated CVE templates", "nuclei", $project.deep.nuclei)
            toolToggle("Trivy - IaC misconfigurations & repo secrets", "trivy", $project.deep.trivy)
        } header: {
            Text("Deep scan (optional)")
        } footer: {
            Text("Uses open-source scanners if installed: `brew install prowler nuclei trivy`.")
        }
    }

    func toolToggle(_ title: String, _ tool: String, _ b: Binding<Bool>) -> some View {
        Toggle(isOn: b) {
            HStack {
                Text(title)
                Spacer()
                Text(tools[tool] == true ? "installed" : "not installed")
                    .font(.caption).foregroundStyle(tools[tool] == true ? Severity.pass.color : .secondary)
            }
        }
        .disabled(tools[tool] != true && !b.wrappedValue)
    }

    func multiline(_ title: String, _ b: Binding<[String]>, _ placeholder: String, height: CGFloat, note: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
            LinesEditor(items: b, placeholder: placeholder, height: height)
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
        }
    }
}
