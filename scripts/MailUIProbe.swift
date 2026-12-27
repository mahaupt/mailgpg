// Run only on a disposable GitHub-hosted desktop. No accounts or mail data needed.
import AppKit
import ApplicationServices

guard ProcessInfo.processInfo.environment["RUNNER_ENVIRONMENT"] == "github-hosted" else {
    fatalError("Requires a GitHub-hosted runner")
}

func report(_ label: String, _ value: Any) {
    print("- \(label) = \(value)")
    fflush(stdout)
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

typealias UI = AXUIElement
func read(_ item: UI, _ key: String) -> CFTypeRef? {
    var value: CFTypeRef?
    AXUIElementCopyAttributeValue(item, key as CFString, &value)
    return value
}
func string(_ item: UI, _ key: String) -> String {
    read(item, key) as? String ?? ""
}
func role(_ item: UI) -> String { string(item, "AXRole") }
func elements(_ item: UI, depth: Int = 0) -> [UI] {
    guard depth < 18 else { return [] }
    let items = read(item, "AXChildren") as? [UI] ?? []
    return [item] + items.flatMap { elements($0, depth: depth + 1) }
}
func controls() -> [UI] {
    (read(app, "AXWindows") as? [UI] ?? []).flatMap { elements($0) }
}
func dumpUI() {
    for el in controls() where ["AXSheet","AXTextField","AXStaticText","AXButton","AXRadioButton","AXPopUpButton","AXCheckBox"].contains(role(el)) {
        let label = ["AXTitle","AXDescription","AXPlaceholderValue","AXSubrole"].map { string(el,$0) }.joined(separator:"|")
        report(role(el), label + (role(el) == "AXStaticText" ? string(el,"AXValue") : ""))
    }
}
func press(_ el: UI) {
    report("Press " + string(el,"AXTitle"), AXUIElementPerformAction(el, "AXPress" as CFString).rawValue)
    Thread.sleep(forTimeInterval: 1)
}
func click(_ title: String) {
    guard let button = controls().first(where: { role($0) == "AXButton" && (string($0,"AXTitle") == title || string($0,"AXDescription") == title) }) else {
        dumpUI()
        exit(1)
    }
    report("Enabled " + title, read(button,"AXEnabled") as? Bool ?? false)
    press(button)
}
func fill(_ label: String, _ value: String) {
    guard let field = controls().first(where: {
        role($0) == "AXTextField" && (string($0,"AXDescription") == label || string($0,"AXTitle") == label)
    }) else { dumpUI(); exit(1) }
    fillField(field,label,value)
}
func fillField(_ field: UI, _ label: String, _ value: String) {
    report("Focus " + label, AXUIElementSetAttributeValue(field,"AXFocused" as CFString,kCFBooleanTrue).rawValue)
    Thread.sleep(forTimeInterval: 0.3)
    guard read(field,"AXFocused") as? Bool == true, mail.isActive else { exit(1) }
    report("Fill " + label, AXUIElementSetAttributeValue(field,"AXValue" as CFString,value as CFString).rawValue)
    key(48)
    if label != "Password:" { report("Match " + label, string(field,"AXValue") == value) }
}
func key(_ code: CGKeyCode, _ flags: CGEventFlags = []) {
    for down in [true,false] {
        let event = CGEvent(keyboardEventSource:nil, virtualKey:code, keyDown:down)!
        event.flags = flags
        event.post(tap:.cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.2)
}
func has(_ label: String) -> Bool {
    controls().contains { string($0,"AXDescription") == label || string($0,"AXTitle") == label }
}
func addAccount(_ user: String) {
    // Choose the manual provider for the loopback IMAP server.
    if let providers = controls().first(where: {
        role($0) == "AXButton" && string($0,"AXDescription").contains("choose from a list")
    }) {
        press(providers)
        Thread.sleep(forTimeInterval: 2)
    }
    let radios = controls().filter { role($0) == "AXRadioButton" }
    if radios.count == 6, let other = radios.last {
        press(other)
        click("Continue")
    }
    if let other = controls().first(where: {
        role($0) == "AXButton" && (string($0,"AXDescription").hasPrefix("Other") || string($0,"AXTitle").hasPrefix("Other"))
    }) {
        press(other)
        if !has("Name:") && has("Continue") { click("Continue") }
    }
    fill("Name:", user.capitalized + " Probe")
    fill("Email Address:", user + "@probe.test")
    fill("Password:", "probe-only")
    click("Sign In")
    for _ in 0..<12 {
        if has("User Name:") { break }
        Thread.sleep(forTimeInterval: 1)
    }
    guard has("User Name:") else { dumpUI(); exit(1) }
    fill("User Name:", user)
    fill("Password:", "probe-only")
    let servers = controls().filter { role($0) == "AXTextField" && string($0,"AXPlaceholderValue") == "mail.example.com" }
    guard servers.count == 2 else { dumpUI(); exit(1) }
    for server in servers { fillField(server,"Server","127.0.0.1") }
    click("Sign In")
    for _ in 0..<18 {
        if has("Done") { break }
        Thread.sleep(forTimeInterval: 1)
    }
    guard has("Done") else { dumpUI(); exit(1) }
    click("Done")
    Thread.sleep(forTimeInterval: 3)
    report("PROBE added account", user)
}
addAccount("alice")
do {
    if let sheet = controls().last(where: { role($0) == "AXSheet" }),
       elements(sheet).contains(where: { string($0,"AXValue") == "Mail Privacy Protection" }) {
        let options = elements(sheet)
        // Mail exposes the two privacy choices as untitled buttons.
        let choices = options.filter { role($0) == "AXButton" && string($0,"AXTitle").isEmpty }
        guard choices.count == 2 else { exit(1) }
        // These buttons do not implement AXPress. Click their reported bounds.
        let choice = choices[0]
        var position = CGPoint.zero
        var size = CGSize.zero
        guard let origin = read(choice,"AXPosition"), let bounds = read(choice,"AXSize"),
              AXValueGetValue(origin as! AXValue, .cgPoint, &position),
              AXValueGetValue(bounds as! AXValue, .cgSize, &size),
              size.width > 0, size.height > 0, mail.isActive else { exit(1) }
        let center = CGPoint(x: position.x + size.width/2, y: position.y + size.height/2)
        report("Privacy option size", size)
        for event in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] {
            CGEvent(mouseEventSource: nil, mouseType: event, mouseCursorPosition: center,
                    mouseButton: .left)?.post(tap: .cghidEventTap)
            Thread.sleep(forTimeInterval: 0.2)
        }
        click("Continue")
    }
    if let getMail = controls().first(where: { string($0,"AXDescription") == "Get Mail" }) { press(getMail) }
    for _ in 0..<25 {
        if FileManager.default.fileExists(atPath:"fetched") { break }
        Thread.sleep(forTimeInterval: 1)
    }
    guard !has("User Name:"), !has("Done") else { exit(1) }
}

func uiLabel(_ el: UI) -> String {
    ["AXTitle","AXDescription","AXIdentifier"].map { string(el,$0) }.joined(separator:"|")
}
func settingsDump() {
    for el in controls() where ["AXWindow","AXToolbar","AXRadioButton","AXCheckBox","AXRow","AXTextField","AXTextArea","AXButton","AXSheet","AXStaticText"].contains(role(el)) {
        report("SET " + role(el), uiLabel(el) + "|" + String(describing: read(el,"AXValue") ?? "" as CFString))
    }
}
guard mail.isActive else { exit(1) }
key(43, .maskCommand)
Thread.sleep(forTimeInterval: 2)
guard let extensions = controls().first(where: {
    uiLabel($0).contains("Extensions") && ["AXButton","AXRadioButton"].contains(role($0))
}) else { settingsDump(); exit(1) }
press(extensions)
Thread.sleep(forTimeInterval: 2)
func extensionToggle() -> UI? {
    guard let row = controls().first(where: { role($0) == "AXRow" && elements($0).contains {
        string($0,"AXValue") == "MailGPG"
    }}) else { return nil }
    return elements(row).first(where: { role($0) == "AXCheckBox" })
}
guard let checkbox = extensionToggle() else { settingsDump(); exit(1) }
if read(checkbox,"AXValue") as? Int == 0 {
    press(checkbox)
    guard let sheet = controls().first(where: { role($0) == "AXSheet" }),
          elements(sheet).contains(where: { string($0,"AXValue").contains("turn on the extension “MailGPG”") }),
          let confirm = elements(sheet).first(where: { string($0,"AXTitle") == "Turn On" })
    else { settingsDump(); exit(1) }
    press(confirm)
}
Thread.sleep(forTimeInterval: 3)
guard let checked = extensionToggle(), read(checked,"AXValue") as? Int == 1
else { settingsDump(); exit(1) }
report("PROBE enabled", true)
guard let settings = controls().first(where: { role($0) == "AXWindow" && string($0,"AXTitle") == "Extensions" }),
      let close = read(settings,"AXCloseButton") else { exit(1) }
press(close as! AXUIElement)
guard let compose = controls().first(where: { string($0,"AXDescription") == "New Message" }) else { exit(1) }
press(compose)
Thread.sleep(forTimeInterval: 5)
guard let editor = controls().first(where: { role($0) == "AXWindow" && string($0,"AXTitle") == "New Message" }),
      elements(editor).contains(where: { string($0,"AXDescription") == "MailGPG" }),
      let to = elements(editor).first(where: { string($0,"AXIdentifier") == "Mail.toField" }),
      let subject = elements(editor).first(where: { string($0,"AXIdentifier") == "Mail.subjectField" })
else { exit(1) }
report("PROBE compose extension", true)
fillField(to, "To", "bob@probe.test")
let probeSubject = "ProbeOutbound" + UUID().uuidString.prefix(12)
fillField(subject, "Subject", probeSubject)
guard mail.isActive, string(subject,"AXValue") == probeSubject else { exit(1) }
let pasteboard = NSPasteboard.general
pasteboard.clearContents()
pasteboard.setString("ProbeBody76231", forType: .string)
key(9, .maskCommand)
Thread.sleep(forTimeInterval: 2)
let file = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("probe.csv")
try "id,name\n1,Alice\n".write(to: file, atomically: true, encoding: .utf8)
pasteboard.clearContents()
pasteboard.writeObjects([file as NSURL])
key(9, .maskCommand)
Thread.sleep(forTimeInterval: 3)
// Mail 27 also exposes text formatting controls as checkboxes.
let toggles = elements(editor).filter {
    role($0) == "AXCheckBox" &&
        ["unlock", "lock", "verified", "unverified"].contains(string($0,"AXDescription"))
}
for option in toggles {
    report("PROBE option", uiLabel(option))
    report("PROBE available", read(option,"AXEnabled") as? Bool ?? false)
    if read(option,"AXValue") as? Int == 0 && read(option,"AXEnabled") as? Bool == true { press(option) }
}
fflush(stdout)
guard toggles.count == 2, toggles.allSatisfy({ read($0,"AXValue") as? Int == 1 }) else { exit(1) }
func saveProbeDraft() {
    guard mail.isActive, let focused = read(app, "AXFocusedWindow"), CFEqual(focused, editor),
          string(subject, "AXValue") == probeSubject else {
        fatalError("Expected the probe compose window before saving")
    }
    key(1, .maskCommand)
}

func probeCommand(_ mode: String) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    let root = ProcessInfo.processInfo.environment["PROBE_ROOT"]!
    let script = mode == "verify" ? "probe-verify.py" : "probe-drafts.py"
    process.arguments = ["python3", root + "/scripts/" + script, mode, probeSubject]
    try! process.run()
    if mode == "save" {
        // Keep the original IMAP poll running so the retry never resets its deadline.
        let retryAt = ProcessInfo.processInfo.systemUptime + 15
        while process.isRunning && ProcessInfo.processInfo.systemUptime < retryAt {
            Thread.sleep(forTimeInterval: 0.2)
        }
        if process.isRunning {
            report("PROBE retry draft save", true)
            saveProbeDraft()
        }
    }
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { exit(1) }
}
saveProbeDraft()
probeCommand("save")
guard let send = elements(editor).first(where: { string($0,"AXIdentifier") == "send" }),
      read(send,"AXEnabled") as? Bool == true else { settingsDump(); exit(1) }
press(send)
Thread.sleep(forTimeInterval: 5)


func selectRow(_ name: String) {
    guard let row = controls().first(where: { role($0) == "AXRow" && elements($0).contains {
        string($0,"AXValue") == name
    }}) else { settingsDump(); exit(1) }
    report("PROBE select " + name, AXUIElementSetAttributeValue(row,"AXSelected" as CFString,kCFBooleanTrue).rawValue)
    Thread.sleep(forTimeInterval: 5)
}
func preview(_ title: String, marker: String) -> Bool {
    func subjectLabel() -> UI? {
        controls().first {
            string($0,"AXIdentifier") == "Mail.messageList.cell.view.subjectLabel" && string($0,"AXValue") == title
        }
    }
    for _ in 0..<20 {
        if subjectLabel() != nil { break }
        Thread.sleep(forTimeInterval: 1)
    }
    guard let label = subjectLabel(), let origin = read(label,"AXPosition"), let bounds = read(label,"AXSize") else { return false }
    var point = CGPoint.zero
    var size = CGSize.zero
    guard AXValueGetValue(origin as! AXValue, .cgPoint, &point),
          AXValueGetValue(bounds as! AXValue, .cgSize, &size), mail.isActive else { return false }
    let center = CGPoint(x: point.x + size.width/2, y: point.y + size.height/2)
    func previewVisible() -> Bool {
        controls().contains { string($0,"AXValue").contains(marker) }
    }
    for _ in 0..<3 {
        if previewVisible() { break }
        for kind in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] {
            let event = CGEvent(mouseEventSource: nil, mouseType: kind, mouseCursorPosition: center, mouseButton: .left)!
            event.setIntegerValueField(.mouseEventClickState, value: 1)
            event.flags = []
            event.post(tap: .cghidEventTap)
            Thread.sleep(forTimeInterval: 0.1)
        }
        Thread.sleep(forTimeInterval: 1.5)
    }
    return previewVisible()
}

probeCommand("verify")
probeCommand("seed")
selectRow("Drafts")

func openDraft() -> UI? {
    let title = "DraftProbe28"
    guard preview(title, marker: "PrivateMarker28") else { return nil }
    key(36)
    Thread.sleep(forTimeInterval: 4)
    let windows = read(app,"AXWindows") as? [UI] ?? []
    return windows.first { win in elements(win).contains {
        string($0,"AXIdentifier") == "Mail.subjectField" && string($0,"AXValue") == title
    }}
}

guard let reopened = openDraft(),
      elements(reopened).contains(where: { string($0,"AXValue").contains("PrivateMarker28") })
else { settingsDump(); exit(1) }
report("PROBE attachment draft decrypted", true)
key(13,.maskCommand)
Thread.sleep(forTimeInterval: 2)
guard !controls().contains(where: { string($0,"AXIdentifier") == "Mail.subjectField" }) else { exit(1) }
report("PROBE attachment editor closed", true)

selectRow("Inbox")
let switchKeys = Process()
switchKeys.executableURL = URL(fileURLWithPath: "/bin/bash")
switchKeys.arguments = [ProcessInfo.processInfo.environment["PROBE_ROOT"]! + "/scripts/probe-recipient.sh"]
try switchKeys.run()
switchKeys.waitUntilExit()
guard switchKeys.terminationStatus == 0 else { exit(1) }

guard let menu = read(app, "AXMenuBar"),
      let add = elements(menu as! UI).first(where: {
          role($0) == "AXMenuItem" && string($0,"AXTitle").hasPrefix("Add Account")
      }) else { fatalError("Missing Add Account menu item") }
press(add)
Thread.sleep(forTimeInterval: 3)
addAccount("bob")
Thread.sleep(forTimeInterval: 5)
func inboxRows() -> [UI] {
    guard let parent = controls().first(where: { role($0) == "AXRow" && elements($0).contains {
        string($0,"AXValue") == "All Inboxes"
    }}) else { return [] }
    if read(parent,"AXDisclosing") as? Bool == false {
        report("Expand inboxes", AXUIElementSetAttributeValue(parent,"AXDisclosing" as CFString,kCFBooleanTrue).rawValue)
        Thread.sleep(forTimeInterval: 2)
    }
    return read(parent,"AXDisclosedRows") as? [UI] ?? []
}
// The sidebar also contains an account heading with the same address.
// Select only the child row of All Inboxes.
func bobInbox() -> UI? {
    inboxRows().first { row in
        elements(row).contains {
            string($0,"AXIdentifier") == "mailbox_title" && string($0,"AXValue") == "bob@probe.test"
        }
    }
}
for _ in 0..<12 {
    if bobInbox() != nil { break }
    Thread.sleep(forTimeInterval: 1)
}
guard let inbox = bobInbox(),
      AXUIElementSetAttributeValue(inbox, "AXSelected" as CFString, kCFBooleanTrue) == .success
else { fatalError("Bob's inbox unavailable") }
Thread.sleep(forTimeInterval: 4)
guard read(inbox,"AXSelected") as? Bool == true,
      preview(probeSubject, marker: "ProbeBody76231") else {
    fatalError("Missing original delivery in Bob's inbox")
}
report("PROBE opened original delivery in Bob's inbox", true)

// Restrict every check to the same reader. A list preview, Sent copy or
// compose window must not supply a missing body or attachment.
func verifiedReader() -> Bool {
    controls().filter { string($0,"AXIdentifier") == "message_view" }.contains { reader in
        let items = elements(reader)
        return items.contains { string($0,"AXIdentifier") == "message.signed.encrypted.header.content" }
            && items.contains {
                string($0,"AXIdentifier") == "message.decode" && string($0,"AXDescription") == "AXExtensionDecoded"
            }
            && items.contains { role($0) == "AXStaticText" && string($0,"AXValue").contains("ProbeBody76231") }
            && items.contains { role($0) == "AXButton" && string($0,"AXDescription") == "probe.csv" }
    }
}
for _ in 0..<10 {
    if verifiedReader() { break }
    Thread.sleep(forTimeInterval: 1)
}
guard verifiedReader() else {
    fatalError("Expected extension-decoded, signed and encrypted mail with the test body and probe.csv")
}
report("PROBE inbox signature, encryption, extension decode, body and CSV verified", true)
