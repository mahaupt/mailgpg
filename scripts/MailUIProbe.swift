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
    guard let button = controls().first(where: { role($0) == "AXButton" && string($0,"AXTitle") == title }) else {
        dumpUI()
        exit(1)
    }
    report("Enabled " + title, read(button,"AXEnabled") as? Bool ?? false)
    press(button)
}
let radios = controls().filter { role($0) == "AXRadioButton" }
guard radios.count == 6, let other = radios.last else { dumpUI(); exit(1) }
press(other)
click("Continue")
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
fill("Name:", "Alice Probe")
fill("Email Address:", "alice@probe.test")
fill("Password:", "probe-only")
click("Sign In")
for _ in 0..<12 {
    if has("User Name:") { break }
    Thread.sleep(forTimeInterval: 1)
}
guard has("User Name:") else { dumpUI(); exit(1) }
do {
    fill("User Name:", "alice")
    fill("Password:", "probe-only")
    let servers = controls().filter { role($0) == "AXTextField" && string($0,"AXPlaceholderValue") == "mail.example.com" }
    guard servers.count == 2 else { exit(1) }
    for server in servers { fillField(server,"Server","127.0.0.1") }
    click("Sign In")
    for _ in 0..<18 {
        if has("Done") { break }
        Thread.sleep(forTimeInterval: 1)
    }
    guard has("Done") else { dumpUI(); exit(1) }
    click("Done")
    Thread.sleep(forTimeInterval: 3)
    if let sheet = controls().last(where: { role($0) == "AXSheet" }),
       elements(sheet).contains(where: { string($0,"AXValue") == "Mail Privacy Protection" }) {
        let options = elements(sheet)
        // Mail 15 exposes the two privacy choices as untitled buttons.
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
fillField(subject, "Subject", "ProbeOutbound76231")
guard mail.isActive, string(subject,"AXValue") == "ProbeOutbound76231" else { exit(1) }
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
let toggles = elements(editor).filter { role($0) == "AXCheckBox" }
for option in toggles {
    report("PROBE option", uiLabel(option))
    report("PROBE available", read(option,"AXEnabled") as? Bool ?? false)
    if read(option,"AXValue") as? Int == 0 && read(option,"AXEnabled") as? Bool == true { press(option) }
}
fflush(stdout)
guard toggles.count == 2, toggles.allSatisfy({ read($0,"AXValue") as? Int == 1 }) else { exit(1) }
func draftCommand(_ mode: String) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    let root = ProcessInfo.processInfo.environment["PROBE_ROOT"]!
    let script = mode == "verify" ? "probe-verify.py" : "probe-drafts.py"
    process.arguments = ["python3", root + "/scripts/" + script, mode]
    try! process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { exit(1) }
}
key(1, .maskCommand)
Thread.sleep(forTimeInterval: 3)
draftCommand("save")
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
draftCommand("verify")
draftCommand("seed")
selectRow("Drafts")

func openDraft(_ number: String) -> UI? {
    let title = "DraftProbe" + number
    guard let label = controls().first(where: {
        string($0,"AXIdentifier") == "Mail.messageList.cell.view.subjectLabel" && string($0,"AXValue") == title
    }), let origin = read(label,"AXPosition"), let bounds = read(label,"AXSize") else { return nil }
    var point = CGPoint.zero
    var size = CGSize.zero
    guard AXValueGetValue(origin as! AXValue, .cgPoint, &point),
          AXValueGetValue(bounds as! AXValue, .cgSize, &size), mail.isActive else { return nil }
    let center = CGPoint(x: point.x + size.width/2, y: point.y + size.height/2)
    func previewVisible() -> Bool {
        controls().contains { string($0,"AXValue").contains("PrivateMarker" + number) }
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
    guard previewVisible() else { return nil }
    key(36)
    Thread.sleep(forTimeInterval: 4)
    let windows = read(app,"AXWindows") as? [UI] ?? []
    return windows.first { win in elements(win).contains {
        string($0,"AXIdentifier") == "Mail.subjectField" && string($0,"AXValue") == title
    }}
}

func lockButton(_ win: UI) -> UI? {
    elements(win).first { role($0) == "AXCheckBox" && ["lock","unlock"].contains(string($0,"AXDescription")) }
}
func observe(_ number: String) -> Int {
    report("PROBE opening", number)
    fflush(stdout)
    guard let win = openDraft(number) else { settingsDump(); return -1 }
    let state = lockButton(win).flatMap { read($0,"AXValue") as? Int } ?? -1
    report("PROBE draft " + number + " lock", state)
    let content = elements(win)
    let visible = content.contains { string($0,"AXValue").contains("PrivateMarker" + number) }
    report("PROBE draft body " + number, visible)
    if number == "28" {
        for el in content where ["AXImage", "AXGroup", "AXAttachment", "AXStaticText"].contains(role(el)) {
            report("PROBE attachment", uiLabel(el) + " " + string(el,"AXValue"))
        }
    }
    guard visible else { return -1 }
    return state
}
func changeElsewhere(_ value: Int) {
    key(45,.maskCommand)
    Thread.sleep(forTimeInterval: 2)
    guard let blank = controls().first(where: { role($0) == "AXWindow" && string($0,"AXTitle") == "New Message" }),
          let lock = lockButton(blank) else { settingsDump(); exit(1) }
    if read(lock,"AXValue") as? Int != value { press(lock) }
    report("PROBE other lock", read(lock,"AXValue") as? Int ?? -1)
    guard read(lock,"AXValue") as? Int == value else { exit(1) }
    key(13,.maskCommand)
    Thread.sleep(forTimeInterval: 1)
}
var sequence: [Int] = []
for desired in [1,0,1] {
    changeElsewhere(desired)
    let observed = observe("29")
    guard observed >= 0 else { exit(1) }
    sequence.append(observed)
    key(13,.maskCommand)
    Thread.sleep(forTimeInterval: 2)
    draftCommand("check")
}
report("PROBE draft 29 sequence", sequence)
if sequence == [1,0,1] { print("::warning::Draft lock followed the unrelated window (#29)") }
let withAttachment = observe("28")
report("PROBE attachment lock", withAttachment)
guard withAttachment >= 0 else { exit(1) }
key(13,.maskCommand)
Thread.sleep(forTimeInterval: 2)
guard !controls().contains(where: { string($0,"AXIdentifier") == "Mail.subjectField" }) else { exit(1) }
report("PROBE attachment editor closed", true)

// Observe delivery without touching the reopened draft's text or padlock.
// Both identities and the SMTP service exist only in this runner.
changeElsewhere(0)
let finalState = observe("29")
guard finalState >= 0 else { exit(1) }
if finalState == 0 {
    guard let draft = controls().first(where: {
        role($0) == "AXWindow" && elements($0).contains {
            string($0,"AXIdentifier") == "Mail.subjectField" && string($0,"AXValue") == "DraftProbe29"
        }
    }), let sendDraft = elements(draft).first(where: { string($0,"AXIdentifier") == "send" }),
        read(sendDraft,"AXEnabled") as? Bool == true else { settingsDump(); exit(1) }
    press(sendDraft)
    Thread.sleep(forTimeInterval: 3)
    // Never dismiss a warning that protects against plaintext delivery.
    if elements(draft).contains(where: { role($0) == "AXSheet" }) {
        report("PROBE draft 29 send sheet", true)
        settingsDump()
        exit(1)
    }
    draftCommand("delivery")
} else {
    print("PROBE draft 29 retained encryption. Skipping unprotected delivery probe.")
}
