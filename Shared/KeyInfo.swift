// KeyInfo.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// Metadata about a single GPG key (public or secret).
///
/// `Codable` so it can be JSON-encoded and sent as `Data` over XPC.
/// `Identifiable` so SwiftUI lists can use it directly.
struct KeyInfo: Codable, Identifiable, Equatable {
    /// Full 40-character hex fingerprint — the stable, unique identifier.
    let fingerprint: String

    /// Last 8 hex characters of the fingerprint. Shown in the UI.
    let keyID: String

    /// Primary email address associated with this key.
    let email: String

    /// All active email addresses associated with this key (primary first).
    let emails: [String]

    /// Calculated validity per active UID, keyed by normalized mailbox.
    var uidValidity: [String: TrustLevel]?

    /// All known email addresses for this key, falling back to `email` when
    /// decoded from older data without `emails`.
    var allEmails: [String] {
        !emails.isEmpty ? emails : (email.isEmpty ? [] : [email])
    }

    /// Returns `true` if `query` matches any email address associated with this key
    /// (case-insensitive, surrounding whitespace ignored).
    func matches(email query: String) -> Bool {
        let normalized = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return false }
        return allEmails.contains { $0.lowercased() == normalized }
    }

    enum SenderUse: Hashable { case signing, sentCopy }

    // GPG reports usable capabilities across the primary key and its subkeys.
    // Secret listings may also contain unavailable private-key stubs.
    struct Capabilities: Codable, Equatable {
        var sign = false
        var encrypt = false
        var decrypt = false
    }

    let capabilities: Capabilities

    private func isActive(at now: Date) -> Bool {
        !fingerprint.isEmpty && !isRevoked && (expiresAt.map { $0 > now } ?? true)
    }

    func canEncryptTo(_ address: String) -> Bool {
        capabilities.encrypt && isActive(at: Date()) && matches(email: address)
    }

    /// Human-readable name from the key's User ID packet.
    let name: String

    /// Owner-trust level (field 8): how much GPG trusts this key owner to certify others.
    let trustLevel: TrustLevel

    /// Calculated validity (field 1): whether this key is considered valid based on
    /// local signatures (`lsign`) and web-of-trust calculations. Use this for the trust badge.
    let validity: TrustLevel

    /// Whether this key has been verified (full or ultimate validity). Convenience accessor.
    var trusted: Bool { validity == .full || validity == .ultimate }

    /// Whether a secret (private) key is available for this fingerprint.
    /// Individual operations still require the corresponding capability.
    let hasSecretKey: Bool

    /// Expiry date, or `nil` if the key never expires.
    let expiresAt: Date?

    /// Whether this key has been revoked by its owner.
    /// A revoked key must not be used for encryption or signing.
    let isRevoked: Bool

    // `Identifiable` — SwiftUI needs a stable `id` property.
    var id: String { fingerprint }

    enum CodingKeys: String, CodingKey {
        case fingerprint
        case keyID
        case email
        case emails
        case uidValidity
        case name
        case trustLevel
        case validity
        case hasSecretKey
        case expiresAt
        case isRevoked
        case capabilities
    }

    init(
        fingerprint: String,
        keyID: String,
        email: String,
        emails: [String]? = nil,
        name: String,
        trustLevel: TrustLevel,
        validity: TrustLevel,
        hasSecretKey: Bool,
        expiresAt: Date?,
        isRevoked: Bool,
        capabilities: Capabilities
    ) {
        self.fingerprint = fingerprint
        self.keyID = keyID
        self.email = email
        self.emails = emails ?? (email.isEmpty ? [] : [email])
        self.name = name
        self.trustLevel = trustLevel
        self.validity = validity
        self.hasSecretKey = hasSecretKey
        self.expiresAt = expiresAt
        self.isRevoked = isRevoked
        self.capabilities = capabilities
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        fingerprint = try container.decode(String.self, forKey: .fingerprint)
        keyID = try container.decode(String.self, forKey: .keyID)
        email = try container.decode(String.self, forKey: .email)
        uidValidity = try container.decodeIfPresent([String: TrustLevel].self, forKey: .uidValidity)
        let decodedEmails = try container.decodeIfPresent([String].self, forKey: .emails)
        emails = decodedEmails ?? (email.isEmpty ? [] : [email])
        name = try container.decode(String.self, forKey: .name)
        trustLevel = try container.decode(TrustLevel.self, forKey: .trustLevel)
        validity = try container.decode(TrustLevel.self, forKey: .validity)
        hasSecretKey = try container.decode(Bool.self, forKey: .hasSecretKey)
        expiresAt = try container.decodeIfPresent(Date.self, forKey: .expiresAt)
        capabilities = try container.decodeIfPresent(Capabilities.self, forKey: .capabilities) ?? Capabilities()
        isRevoked = try container.decode(Bool.self, forKey: .isRevoked)
    }

    func supports(_ use: SenderUse, at now: Date = Date()) -> Bool {
        guard hasSecretKey, isActive(at: now) else { return false }
        switch use {
        case .signing: return capabilities.sign
        case .sentCopy: return capabilities.encrypt && capabilities.decrypt
        }
    }

    /// Compose annotations can outlive a change in the local keyring.
    static func validateRecipients(_ recipients: [String: String], against keys: [KeyInfo]) throws {
        for (address, fingerprint) in recipients {
            guard keys.contains(where: {
                $0.fingerprint.caseInsensitiveCompare(fingerprint) == .orderedSame && $0.canEncryptTo(address)
            }) else {
                throw GPGXPCError.make(.keyNotFound, message:
                    "The encryption key for \(address) is no longer usable. Check Manage Keys and try again.")
            }
        }
    }

    /// Never change an explicit identity silently, even when its key disappears.
    static func selectSenderKey(
        for use: SenderUse,
        from keys: [KeyInfo],
        senderEmail: String,
        defaultFingerprint: String?,
        overrides: [String: String] = [:],
        now: Date = Date()
    ) -> KeyInfo? {
        let address = senderEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matches = keys.filter { $0.supports(use, at: now) && $0.matches(email: address) }
        if let preferred = overrides[address] {
            return matches.first { $0.fingerprint.caseInsensitiveCompare(preferred) == .orderedSame }
        }
        if matches.count == 1 { return matches.first }
        guard let fallback = defaultFingerprint?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return nil
        }
        return matches.first { $0.fingerprint.caseInsensitiveCompare(fallback) == .orderedSame }
    }
}

/// Address keys are normalized by MEEmailAddress.bareAddress or the key detail view.
struct RecipientPins {
    private(set) var values: [String: String]

    func validate(_ recipients: [String: String]) throws {
        for (email, fingerprint) in recipients {
            if let pinned = values[email], pinned != fingerprint.uppercased() {
                throw NSError(domain: "com.mahaupt.mailgpg", code: 5, userInfo: [
                    NSLocalizedDescriptionKey: "The public key for \(email) has changed. Confirm the new fingerprint through another channel, then replace the pin in Manage Keys."
                ])
            }
        }
    }

    mutating func recordSuccessfulEncryption(_ recipients: [String: String]) throws {
        // Another window may have pinned a different key while GPG was running.
        try validate(recipients)
        for (email, fingerprint) in recipients {
            values[email] = fingerprint.uppercased()
        }
    }

    mutating func replace(for email: String, expected: String, with fingerprint: String) throws {
        guard values[email] == expected else {
            throw NSError(domain: "com.mahaupt.mailgpg", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "The saved fingerprint changed. Review it again before replacing it."
            ])
        }
        values[email] = fingerprint.uppercased()
    }
}

/// Only keys used exclusively by blind recipients need anonymous key packets.
/// The sender must always be able to open the sent copy.
nonisolated struct EncryptionRecipients {
    let visible: [String]
    let hidden: [String]

    static let signingOnly = EncryptionRecipients()

    private init() {
        visible = []
        hidden = []
    }

    init(keys: [String: String], visibleAddresses: Set<String>, sender: String) {
        var publicKeys: Set<String> = [sender.uppercased()]
        var blindKeys = Set<String>()
        for (address, fingerprint) in keys {
            if visibleAddresses.contains(address) {
                publicKeys.insert(fingerprint.uppercased())
            } else {
                blindKeys.insert(fingerprint.uppercased())
            }
        }
        visible = publicKeys.sorted()
        hidden = blindKeys.subtracting(publicKeys).sorted()
    }
}
