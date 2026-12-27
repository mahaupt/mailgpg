// SecurityStatus.swift
// MailGPGExtension

import Foundation

/// A single PGP signer attached to a message.
struct Signer: Equatable, Codable {
    /// The email address associated with the signing key.
    let email: String
    /// Short key ID shown in the UI (last 8 hex chars of the fingerprint).
    let keyID: String
    /// Full 40-char hex fingerprint.
    let fingerprint: String
    /// Calculated validity of the displayed UID.
    let trustLevel: TrustLevel
    var uidValidity: [String: TrustLevel]? = nil
    /// Convenience: true when trust is full or ultimate.
    var trusted: Bool { trustLevel == .full || trustLevel == .ultimate }
}

/// The PGP security state of a received message.
enum SecurityStatus: Equatable, Codable {
    /// Message was encrypted. May also carry verified signatures.
    case encrypted(signers: [Signer])
    /// Message was not encrypted but carries one or more valid signatures.
    case signed(signers: [Signer])
    /// A signature was present but verification failed (e.g. tampered content).
    case signatureInvalid(reason: String)
    /// The message was encrypted but we could not decrypt it.
    case decryptionFailed(reason: String)
    /// Signed or encrypted with a key we don't have locally and couldn't fetch.
    case keyNotFound(keyID: String)
    /// No PGP content detected.
    case plain
}

extension SecurityStatus {
    /// The sender's key may be present solely to encrypt the sent copy.
    static func outgoing(encrypted: Bool, signed: Bool, senderKey: KeyInfo?, sender: String) -> SecurityStatus {
        guard signed else { return encrypted ? .encrypted(signers: []) : .plain }
        guard let key = senderKey else { return .signatureInvalid(reason: "Missing signing key") }
        let signer = Signer(email: key.email, keyID: key.keyID, fingerprint: key.fingerprint,
                            trustLevel: key.validity, uidValidity: key.uidValidity)
        let status: SecurityStatus = encrypted ? .encrypted(signers: [signer]) : .signed(signers: [signer])
        return status.checkingSenderIdentity(from: sender)
    }

    func checkingSenderIdentity(from senderEmail: String?) -> SecurityStatus {
        let signers: [Signer]
        switch self {
        case .signed(let values), .encrypted(let values):
            signers = values
        default:
            return self
        }
        guard !signers.isEmpty else { return self }

        let sender = senderEmail?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let sender, !sender.isEmpty else {
            return .signatureInvalid(
                reason: "The signature cannot authenticate a message without one valid From address.")
        }
        let matches = signers.compactMap { signer -> Signer? in
            guard let identities = signer.uidValidity else {
                return signer.email.lowercased() == sender ? signer : nil
            }
            guard let validity = identities[sender] else { return nil }
            return Signer(email: sender, keyID: signer.keyID, fingerprint: signer.fingerprint,
                          trustLevel: validity)
        }
        if !matches.isEmpty {
            if case .encrypted = self { return .encrypted(signers: matches) }
            return .signed(signers: matches)
        }

        let signerAddresses = signers.map(\.email).filter { !$0.isEmpty }
        let signerDescription = signerAddresses.isEmpty
            ? "an unidentified key"
            : signerAddresses.joined(separator: ", ")
        return .signatureInvalid(
            reason: "Signed by \(signerDescription), but the message claims to be from \(sender).")
    }
}
