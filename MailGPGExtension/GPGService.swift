// GPGService.swift
// MailGPGExtension (extension only)

import Foundation

// MARK: - HostAppReachability

/// Thread-safe shared state tracking whether the GPG host app is reachable.
/// `nil` = not yet checked, `true` = confirmed, `false` = unreachable.
/// Updated by GPGService after ping attempts and connection changes;
/// read by MessageSecurityHandler to drive the compose button indicator.
final class HostAppReachability: @unchecked Sendable {
    static let shared = HostAppReachability()
    private let lock = NSLock()
    private var _isAvailable: Bool?
    private var _isChecking = false

    var isAvailable: Bool? {
        get { lock.lock(); defer { lock.unlock() }; return _isAvailable }
        set { lock.lock(); defer { lock.unlock() }; _isAvailable = newValue; _isChecking = false }
    }

    /// Atomically claim the "checking" slot. Returns `true` if this caller
    /// should perform the ping; `false` if another caller is already doing it.
    func beginCheckIfNeeded() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard _isAvailable == nil, !_isChecking else { return false }
        _isChecking = true
        return true
    }
}

// MARK: - GPGService

/// The public API surface for GPG operations inside the Mail extension.
///
/// All methods are `async throws` — callers just `await` them like any
/// other async Swift call. Internally this wraps the XPC callback protocol.
///
/// ## Usage
///     let signed = try await GPGService.shared.sign(data: body, signerKeyID: keyID)
actor GPGService {

    static let shared = GPGService()

    private let connection = GPGServiceConnection()

    private init() {
        // Seed default keyservers into the shared UserDefaults container so the
        // host app can read them without duplicating the list.
        if (Self.defaults?.stringArray(forKey: "keyservers") ?? []).isEmpty {
            Self.defaults?.set(Self.defaultKeyservers, forKey: "keyservers")
        }
        // Permanently wire connection availability changes to HostAppReachability.
        // true  = connect() called optimistically → nil (re-checking, not confirmed yet)
        // false = connection failed / host app quit → false (confirmed unavailable)
        connection.onAvailabilityChanged = { available in
            HostAppReachability.shared.isAvailable = available ? nil : false
        }
    }

    /// Each request has its own error handler. A lost XPC connection and
    /// a late helper reply can race, but only one may resume the caller.
    private func call<T: Sendable>(
        _ send: (GPGXPCProtocol, OneShotRelay<T>) -> Void
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let relay = OneShotRelay(continuation)
            do {
                let proxy = try connection.proxy { relay.resume(throwing: $0) }
                send(proxy, relay)
            } catch {
                relay.resume(throwing: error)
            }
        }
    }

    // MARK: - Diagnostics

    func ping() async throws -> String {
        let version: String = try await call { proxy, relay in
            proxy.ping { version, error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: version ?? "(no version returned)")
            }
        }
        HostAppReachability.shared.isAvailable = true
        return version
    }

    /// Returns a full snapshot of the GPG environment on the host machine.
    func getSystemStatus() async throws -> SystemStatus {
        try await call { proxy, relay in
            proxy.getSystemStatus { statusJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let statusJSON else {
                    relay.resume(throwing: GPGXPCError.make(.encodingFailed)); return
                }
                relay.resume(with: statusJSON, as: SystemStatus.self)
            }
        }
    }

    /// Write `pinentry-mac` to `gpg-agent.conf` and restart the agent.
    func fixPinentry() async throws {
        try await call { (proxy: GPGXPCProtocol, relay: OneShotRelay<Void>) in
            proxy.fixPinentry { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    // MARK: - Outgoing

    func sign(data: Data, signerKeyID: String) async throws -> Data {
        try await call { proxy, relay in
            proxy.sign(data: data, signerKeyID: signerKeyID) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    func encrypt(data: Data, recipients: EncryptionRecipients) async throws -> Data {
        try await call { proxy, relay in
            proxy.encrypt(data: data, recipientFingerprints: recipients.visible, hiddenFingerprints: recipients.hidden) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    func signAndEncrypt(data: Data, signerKeyID: String,
                        recipients: EncryptionRecipients) async throws -> Data {
        try await call { proxy, relay in
            proxy.signAndEncrypt(data: data, signerKeyID: signerKeyID,
                                 recipientFingerprints: recipients.visible, hiddenFingerprints: recipients.hidden) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    // MARK: - Incoming

    // Forward callbacks directly to MailKit's bounded wait. A dropped XPC
    // reply must not leave a suspended Swift continuation behind.
    func decrypt(data: Data, reply: @escaping (Result<(Data, SecurityStatus), Error>) -> Void) {
        do {
            let proxy = try connection.proxy { reply(.failure($0)) }
            proxy.decrypt(data: data) { plaintext, json, error in
                reply(Result {
                    if let error { throw error }
                    guard let plaintext, let json else { throw GPGXPCError.make(.encodingFailed) }
                    return (plaintext, try xpcDecode(SecurityStatus.self, from: json))
                })
            }
        } catch {
            reply(.failure(error))
        }
    }

    func verify(_ message: SignedMessage, reply: @escaping (Result<SecurityStatus, Error>) -> Void) {
        do {
            let proxy = try connection.proxy { reply(.failure($0)) }
            proxy.verify(data: message.verificationData, signature: message.signature) { json, error in
                reply(Result {
                    if let error { throw error }
                    guard let json else { throw GPGXPCError.make(.encodingFailed) }
                    return try xpcDecode(SecurityStatus.self, from: json)
                })
            }
        } catch {
            reply(.failure(error))
        }
    }

    func fetchAndVerify(data: Data, keyID: String) async throws -> SecurityStatus {
        let json: Data = try await call { proxy, relay in
            proxy.fetchAndVerify(data: data, keyID: keyID) { result, error in
                relay.resume(with: result, error: error)
            }
        }
        let status = try xpcDecode(SecurityStatus.self, from: json)
        return status.checkingSenderIdentity(from: SenderAddress.extract(from: data))
    }

    // MARK: - Key management

    func lookupKey(email: String) async throws -> KeyInfo? {
        try await call { proxy, relay in
            proxy.lookupKey(email: email) { keyInfoJSON, error in
                if let error { relay.resume(throwing: error); return }
                // nil data with no error means the key simply doesn't exist.
                guard let keyInfoJSON else {
                    relay.resume(returning: Optional<KeyInfo>.none)
                    return
                }
                do {
                    relay.resume(returning: try xpcDecode(KeyInfo.self, from: keyInfoJSON))
                } catch {
                    relay.resume(throwing: error)
                }
            }
        }
    }

    func listSecretKeys() async throws -> [KeyInfo] {
        try await call { proxy, relay in
            proxy.listSecretKeys { keyListJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyListJSON else {
                    relay.resume(returning: [])
                    return
                }
                relay.resume(with: keyListJSON, as: [KeyInfo].self)
            }
        }
    }

    func importKey(armoredKey: String) async throws -> KeyInfo {
        try await call { proxy, relay in
            proxy.importKey(armoredKey: armoredKey) { keyInfoJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyInfoJSON else {
                    relay.resume(throwing: GPGXPCError.make(.encodingFailed))
                    return
                }
                relay.resume(with: keyInfoJSON, as: KeyInfo.self)
            }
        }
    }

    func listPublicKeys() async throws -> [KeyInfo] {
        try await call { proxy, relay in
            proxy.listPublicKeys { keyListJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyListJSON else {
                    relay.resume(returning: [])
                    return
                }
                relay.resume(with: keyListJSON, as: [KeyInfo].self)
            }
        }
    }

    func deleteKey(fingerprint: String) async throws {
        try await call { (proxy: GPGXPCProtocol, relay: OneShotRelay<Void>) in
            proxy.deleteKey(fingerprint: fingerprint) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    func lsignKey(fingerprint: String) async throws {
        try await call { (proxy: GPGXPCProtocol, relay: OneShotRelay<Void>) in
            proxy.lsignKey(fingerprint: fingerprint) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    func setTrust(fingerprint: String, level: TrustLevel) async throws {
        try await call { (proxy: GPGXPCProtocol, relay: OneShotRelay<Void>) in
            proxy.setTrust(fingerprint: fingerprint, level: level.rawValue) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    // MARK: - Default signing key (UserDefaults, no XPC needed)

    private static let defaults = UserDefaults(suiteName: "group.com.mahaupt.mailgpg")

    // MARK: - Pinned recipient keys (trust on first use)

    private static let pinnedKeysDefault = "pinnedKeys"

    private var recipientPins: RecipientPins {
        let values = Self.defaults?.dictionary(forKey: Self.pinnedKeysDefault) as? [String: String]
        return RecipientPins(values: values ?? [:])
    }

    func pinnedFingerprint(for email: String) -> String? {
        recipientPins.values[email.lowercased()]
    }

    func validatePins(_ recipients: [String: String]) throws {
        try recipientPins.validate(recipients)
    }

    // Keep each read/check/write synchronous inside this actor.
    func recordSuccessfulEncryption(_ recipients: [String: String]) throws {
        var pins = recipientPins
        let previous = pins.values
        try pins.recordSuccessfulEncryption(recipients)
        if previous != pins.values {
            Self.defaults?.set(pins.values, forKey: Self.pinnedKeysDefault)
        }
    }

    func replacePin(for email: String, expected: String, with fingerprint: String) throws {
        var pins = recipientPins
        try pins.replace(for: email, expected: expected, with: fingerprint)
        Self.defaults?.set(pins.values, forKey: Self.pinnedKeysDefault)
    }

    func senderOverrides(for use: KeyInfo.SenderUse) -> [String: String] {
        // Existing address choices applied to both operations. Keep them until
        // the user explicitly changes either picker.
        if use == .sentCopy,
           let saved = Self.defaults?.dictionary(forKey: "sentCopyKeysByAddress") as? [String: String] {
            return saved
        }
        return Self.defaults?.dictionary(forKey: "signingKeysByAddress") as? [String: String] ?? [:]
    }

    func setSenderKey(_ fingerprint: String?, for address: String, use: KeyInfo.SenderUse) {
        var overrides = senderOverrides(for: use)
        overrides[address.lowercased()] = fingerprint
        if use == .signing {
            if Self.defaults?.object(forKey: "sentCopyKeysByAddress") == nil {
                Self.defaults?.set(senderOverrides(for: .sentCopy), forKey: "sentCopyKeysByAddress")
            }
            Self.defaults?.set(overrides, forKey: "signingKeysByAddress")
        } else {
            Self.defaults?.set(overrides, forKey: "sentCopyKeysByAddress")
        }
    }

    func getDefaultSigningKey() -> String? {
        Self.defaults?.string(forKey: "defaultSigningKeyFingerprint")
    }

    func setDefaultSigningKey(_ fingerprint: String?) {
        Self.defaults?.set(fingerprint, forKey: "defaultSigningKeyFingerprint")
    }

    // MARK: - Keyservers (UserDefaults, no XPC needed)

    static let defaultKeyservers = [
        "hkps://keys.openpgp.org",
        "hkps://keys.mailvelope.com",
        "hkps://keyserver.ubuntu.com",
    ]

    nonisolated func getKeyservers() -> [String] {
        Self.defaults?.stringArray(forKey: "keyservers") ?? Self.defaultKeyservers
    }

    nonisolated func setKeyservers(_ servers: [String]) {
        Self.defaults?.set(servers, forKey: "keyservers")
    }
}

// MARK: - Continuation helpers

/// Makes resuming a continuation from an XPC reply block more concise.
private extension OneShotRelay where T == Data {
    func resume(with result: Data?, error: Error?) {
        if let error { resume(throwing: error); return }
        guard let result else { resume(throwing: GPGXPCError.make(.encodingFailed)); return }
        resume(returning: result)
    }
}

private extension OneShotRelay where T: Decodable {
    /// Decode JSON data and resume the continuation with the decoded value.
    func resume(with data: Data, as type: T.Type) {
        do {
            resume(returning: try xpcDecode(type, from: data))
        } catch {
            resume(throwing: error)
        }
    }
}
