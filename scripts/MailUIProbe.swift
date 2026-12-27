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

// Search only for synthetic markers. Do not log message contents.
let subject = "MailProbeSubject7823"
let body = "MailProbeBody6439"
let fixture = FileManager.default.temporaryDirectory.appendingPathComponent("probe.eml")
let message = [
    "From: alice@example.invalid", "To: bob@example.invalid", "Subject: \(subject)",
    "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "", body, ""
].joined(separator: "\r\n")
try message.write(to: fixture, atomically: true, encoding: .utf8)
let reader = Process()
reader.executableURL = URL(fileURLWithPath: "/usr/bin/open")
reader.arguments = ["-b", "com.apple.mail", fixture.path]
try reader.run()
reader.waitUntilExit()
report("Open fixture exit", reader.terminationStatus)

func inspect(_ element: AXUIElement, depth: Int, markers: inout Set<String>, budget: inout Int) {
    guard depth < 24, budget > 0 else { return }
    budget -= 1
    for name in ["AXTitle", "AXValue", "AXDescription"] {
        var value: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success,
           let text = value as? String {
            for marker in [subject, body] where text.contains(marker) { markers.insert(marker) }
        }
    }
    var value: CFTypeRef?
    if AXUIElementCopyAttributeValue(element, "AXChildren" as CFString, &value) == .success,
       let items = value as? [AXUIElement] {
        for item in items { inspect(item, depth: depth + 1, markers: &markers, budget: &budget) }
    }
}

var markers = Set<String>()
for _ in 0..<10 {
    Thread.sleep(forTimeInterval: 1)
    var budget = 500
    let current = attribute(app, "AXWindows") as? [AXUIElement] ?? []
    for item in current { inspect(item, depth: 0, markers: &markers, budget: &budget) }
    if markers.count == 2 { break }
}
report("Fixture subject visible", markers.contains(subject))
report("Fixture body visible", markers.contains(body))
if markers.count != 2 { print("::warning::Mail did not expose both fixture markers") }

func describeControls(_ node: AXUIElement, depth: Int) {
    guard depth < 10 else { return }
    func read(_ name: String) -> CFTypeRef? {
        var value: CFTypeRef?
        AXUIElementCopyAttributeValue(node, name as CFString, &value)
        return value
    }
    let role = read("AXRole") as? String ?? "?"
    if ["AXWindow", "AXSheet", "AXButton", "AXRadioButton"].contains(role) {
        report(role, read("AXTitle") as? String ?? "-")
    }
    for child in read("AXChildren") as? [AXUIElement] ?? [] {
        describeControls(child, depth: depth + 1)
    }
}
if markers.count != 2 {
    for item in attribute(app, "AXWindows") as? [AXUIElement] ?? [] {
        describeControls(item, depth: 0)
    }
}
