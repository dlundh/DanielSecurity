import Foundation
import SecurityCore

// DanielSecurity
//   (no arguments)                      open the app
//   --list                              list projects
//   --scenarios <name>                  how an attacker gets in, from the latest saved scan
//   --scan <name> [--export fixplan|claude|json|report] [--out <file>] [--fail-on critical|high|medium|low]
//                                       headless scan for CI / scheduled runs; exit 1 if findings at or above --fail-on

let args = CommandLine.arguments
if args.contains("--selftest") {
    let i = args.firstIndex(of: "--selftest")!
    let server = i + 1 < args.count && args[i + 1].hasPrefix("http") ? args[i + 1] : nil
    MainPump.prepare()
    let results = MainPump.run { await SelfTest.run(server: server, feeds: args.contains("--feeds")) }
    for t in results { print("\(t.ok ? "PASS" : "FAIL")  \(t.name)  —  \(t.detail)") }
    let failed = results.filter { !$0.ok }.count
    print("\n\(results.count - failed)/\(results.count) passed" + (server == nil ? " (start Scripts/vulnerable_server.py and pass its URL to also test the injection detectors)" : ""))
    exit(failed == 0 ? 0 : 1)
} else if args.contains("--render") {
    MainActor.assumeIsolated { Render.main(args) }
} else if args.contains("--scan") || args.contains("--scenarios") || args.contains("--list") || args.contains("--help") {
    Headless.main(args)
} else {
    DanielSecurityApp.main()
}
