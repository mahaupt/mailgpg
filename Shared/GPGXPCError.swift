// GPGXPCError.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// The error domain used for all XPC bridge errors.
let GPGXPCErrorDomain = "com.mahaupt.mailgpg.xpc"

/// Typed error codes that cross the XPC boundary.
///
/// XPC only speaks `NSError`, so we represent errors as integer codes
/// in a shared domain. Both sides use `GPGXPCError.make(_:)` to create
/// errors and `GPGXPCError(nsError:)` to read them back.
enum GPGXPCError: Int, Error {
    /// The host app is not running — the user must open MailGPG first.
    case hostAppNotRunning  = 1
    /// GPG binary not found at any known path on this machine.
    case gpgNotFound        = 2
    /// GPG ran but exited with a non-zero status. The error's
    /// `localizedDescription` contains the stderr output.
    case gpgFailed          = 3
    /// The requested key was not found locally or on the keyserver.
    case keyNotFound        = 4
    /// JSON encoding or decoding failed on one side of the bridge.
    case encodingFailed     = 5

    case missingSecretKey = 6
    case promptCancelled = 7
    case agentUnavailable = 8
    case incompleteMessage = 9
    case integrityFailure = 10
    case timedOut = 11
    case outputTooLarge = 12

    /// Only fixed text is suitable for the diagnostics panel. Never include
    /// GPG stderr, key IDs, sender addresses or message headers.
    var decryptionAdvice: String {
        switch self {
        case .timedOut: return "GPG timed out. Check for a passphrase prompt and retry."
        case .outputTooLarge: return "Decrypted message exceeds the size limit. Ask for smaller attachments."
        case .missingSecretKey: return "No matching private key. Check your private keys in GPG."
        case .promptCancelled: return "Passphrase entry cancelled. Reopen the message to retry."
        case .agentUnavailable: return "GPG agent unavailable. Check the agent and retry."
        case .incompleteMessage: return "Missing or unreadable PGP data. Download the full message and retry."
        case .integrityFailure: return "GPG rejected the message integrity check. Ask for a new copy."
        case .hostAppNotRunning: return "MailGPG helper unavailable. Open MailGPG and retry."
        case .gpgNotFound: return "GPG unavailable. Check your installation."
        default: return "Decryption failed. Check your GPG setup and retry."
        }
    }

    /// Create an `NSError` suitable for sending through XPC.
    static func make(_ code: GPGXPCError, message: String? = nil) -> NSError {
        var info: [String: Any] = [:]
        if let message {
            info[NSLocalizedDescriptionKey] = message
        }
        return NSError(domain: GPGXPCErrorDomain, code: code.rawValue, userInfo: info)
    }

    /// Read an `NSError` that came back through XPC.
    /// Returns `nil` if the error belongs to a different domain.
    init?(nsError: Error) {
        let ns = nsError as NSError
        guard ns.domain == GPGXPCErrorDomain,
              let code = GPGXPCError(rawValue: ns.code) else { return nil }
        self = code
    }
}
