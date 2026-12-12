import Foundation
import SecurityCore

// DanielSecurity
//   (no arguments)                      open the app
//   --list                              list projects
//   --scan <name> [--export fixplan|claude|json|report] [--out <file>] [--fail-on critical|high|medium|low]
//                                       headless scan for CI / scheduled runs; exit 1 if findings at or above --fail-on

let args = CommandLine.arguments
if args.contains("--render") {
    MainActor.assumeIsolated { Render.main(args) }
} else if args.contains("--scan") || args.contains("--list") || args.contains("--help") {
    Headless.main(args)
} else {
    DanielSecurityApp.main()
}
