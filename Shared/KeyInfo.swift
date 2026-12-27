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

    func canEncryptTo(_ address: String) -> Bool {
        !fingerprint.isEmpty && !isRevoked && (expiresAt.map { $0 > Date() } ?? true)
            && matches(email: address)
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
    /// `true` means we can sign or decrypt with this key.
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
        isRevoked: Bool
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
        isRevoked = try container.decode(Bool.self, forKey: .isRevoked)
    }

    /// Choose the best usable signing key for `senderEmail`, honoring the user's
    /// explicit default signing key when resolving multiple keys sharing an email.
    static func selectSigningKey(
        from keys: [KeyInfo],
        senderEmail: String,
        defaultFingerprint: String?,
        now: Date = Date()
    ) -> KeyInfo? {
        let usable = keys.filter { !$0.isRevoked && ($0.expiresAt.map { $0 > now } ?? true) }
        guard !usable.isEmpty else { return nil }

        let normalizedSender = senderEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedDefault = defaultFingerprint?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
        let defaultKey: KeyInfo? = {
            guard let fp = normalizedDefault, !fp.isEmpty else { return nil }
            return usable.first { $0.fingerprint.uppercased() == fp }
        }()

        // 1. User's explicit default key, if it matches the sender address (resolves multi-key ambiguity)
        if let defaultKey, !normalizedSender.isEmpty, defaultKey.matches(email: normalizedSender) {
            return defaultKey
        }
        // 2. Any usable key whose UIDs include the sender address
        if !normalizedSender.isEmpty, let matched = usable.first(where: { $0.matches(email: normalizedSender) }) {
            return matched
        }
        // 3. User's explicit default key as fallback when no key matches the sender address
        if let defaultKey {
            return defaultKey
        }
        // 4. First usable key
        return usable.first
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
