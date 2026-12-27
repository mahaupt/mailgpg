// GPGServiceListener.swift
// MailGPG (host app only)

import Foundation
import Security

/// The Mach service name both sides must agree on.
/// Think of it like a port number — the extension dials this name,
/// the host app listens on it.
let GPGServiceName = "com.mahaupt.mailgpg.gpgservice"

/// Sets up and runs the XPC listener on the host-app side.
///
/// `NSXPCListener` is the server half of XPC. When the extension calls
/// `NSXPCConnection(machServiceName:)`, the OS routes that connection
/// request here. We then decide whether to accept it.
final class GPGServiceListener: NSObject, NSXPCListenerDelegate {

    private let listener: NSXPCListener

    override init() {
        listener = NSXPCListener(machServiceName: GPGServiceName)
        super.init()
        listener.delegate = self
    }

    /// Call once at app launch. The listener runs until the app quits.
    func start() {
        listener.resume()
        print("[GPGServiceListener] Listening on \(GPGServiceName)")
    }

    // MARK: - NSXPCListenerDelegate

    /// Called by XPC for every incoming connection attempt.
    /// Return `true` to accept, `false` to reject.
    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection connection: NSXPCConnection
    ) -> Bool {

        // Let XPC enforce the requirement on this connection before dispatching
        // messages. Looking up the peer by PID separately races process reuse.
        guard let team = Self.signingTeam(), let requirement = Self.clientRequirement(team: team) else {
            print("[GPGServiceListener] Missing or invalid host signing team")
            return false
        }
        connection.setCodeSigningRequirement(requirement)

        // Tell XPC what protocol the remote side (extension) can call on us.
        connection.exportedInterface = NSXPCInterface(with: GPGXPCProtocol.self)

        // The object that actually handles the calls — created fresh per connection.
        connection.exportedObject = GPGServiceImpl()

        // Must call resume() or the connection stays suspended and nothing works.
        connection.resume()

        print("[GPGServiceListener] Accepted connection from extension")
        return true
    }

    // MARK: - Security validation

    private static func signingTeam() -> String? {
        var running: SecCode?
        var code: SecStaticCode?
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
              SecCodeCopyStaticCode(running, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, flags, &info) == errSecSuccess,
              let info else { return nil }
        return (info as NSDictionary)[kSecCodeInfoTeamIdentifier] as? String
    }

    static func clientRequirement(team: String) -> String? {
        guard team.utf8.count == 10,
              team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) })
        else { return nil }
        return """
            identifier "com.mahaupt.MailGPG.MailGPGExtension"
            and anchor apple generic
            and certificate leaf[subject.OU] = "\(team)"
            """
    }
}
