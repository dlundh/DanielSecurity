import SwiftUI
import SecurityCore

struct ProjectEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State var project: Project
    let isNew: Bool
    @State private var token = ""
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
        }
    }

    func save(scan: Bool) {
        project.name = project.name.trimmingCharacters(in: .whitespaces)
        Keychain.save(project.id, token.trimmingCharacters(in: .whitespacesAndNewlines))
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
            Text("A project is anything you want to keep secure: an iOS app, a website, an API, or an AWS backend. Turn on only the checks that apply.")
        }
    }

    var aws: some View {
        Section {
            Toggle("Check AWS configuration", isOn: $project.aws.enabled)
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
            Text("AWS")
        } footer: {
            if project.aws.enabled {
                Text("Uses the AWS CLI's read-only Describe/List/Get calls. Best with an identity that has only the SecurityAudit and ViewOnlyAccess managed policies.")
            }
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
            Toggle("Analyse an iOS app build", isOn: $project.mobile.enabled)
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
