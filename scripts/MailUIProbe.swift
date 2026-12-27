// Run only on a disposable GitHub-hosted desktop. No accounts or mail data needed.
import AppKit
import ApplicationServices

guard ProcessInfo.processInfo.environment["RUNNER_ENVIRONMENT"] == "github-hosted" else {
    fatalError("Requires a GitHub-hosted runner")
}

func report(_ label: String, _ value: Any) {
    print("- \(label) = \(value)")
}

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    let result = AXUIElementCopyAttributeValue(element, name as CFString, &value)
    if result != .success { report(name, result.rawValue) }
    return value
}

report("Desktop displays", NSScreen.screens.count)
report("Accessibility trusted", AXIsProcessTrusted())
let open = Process()
open.executableURL = URL(fileURLWithPath: "/usr/bin/open")
open.arguments = ["-b", "com.apple.mail"]
try open.run()
open.waitUntilExit()
report("Launch exit", open.terminationStatus)
for _ in 0..<30 {
    if NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.mail")
        .first?.isFinishedLaunching == true { break }
    Thread.sleep(forTimeInterval: 1)
}
guard let mail = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.mail").first
else { fatalError("Mail process unavailable") }
report("Finished launching", mail.isFinishedLaunching)
Thread.sleep(forTimeInterval: 4)
let app = AXUIElementCreateApplication(mail.processIdentifier)
AXUIElementSetMessagingTimeout(app, 3)
guard let windows = attribute(app, "AXWindows") as? [AXUIElement], !windows.isEmpty else {
    fatalError("No accessible Mail window")
}
report("Accessible windows", windows.count)
let window = windows[0]
let children = attribute(window, "AXChildren") as? [AXUIElement] ?? []
report("Direct UI elements", children.count)
let result = AXUIElementPerformAction(window, "AXRaise" as CFString)
report("Raise Mail window", result.rawValue)
guard result == .success, !children.isEmpty else { exit(1) }
