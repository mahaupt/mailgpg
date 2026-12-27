// MessageSecurityHandler.swift
// MailGPGExtension

import CryptoKit
import MailKit
import os

private let log = Logger(subsystem: "com.mahaupt.mailgpg", category: "encode")

class MessageSecurityHandler: NSObject, MEMessageSecurityHandler {

    static let shared = MessageSecurityHandler()

    /// Encoding is keyed by Mail's UUID and effective inputs; decoding is keyed
    /// by exact message content so attacker-controlled headers cannot alias it.
    private var encodeCache: [String: MEMessageEncodingResult] = [:]
    private let decodeCache = DecodeCache<MEDecodedMessage>()
    // MailKit may persist context. Keep the original bytes only in memory,
    // bound to their digest, and never put message bodies into the context.
    private struct MissingSignature: Codable {
        let digest: String
        let keyID: String
    }
    private enum SignatureReview {
        case pending(Data, keyID: String)
        case checked(SecurityStatus)
    }
    private nonisolated static let reviews = DecodeCache<SignatureReview>()
    private let cacheLock = NSLock()

    private nonisolated static func contentKey(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func cachedEncodeResult(for key: String?) -> MEMessageEncodingResult? {
        guard let key else { return nil }
        cacheLock.lock()
        defer { cacheLock.unlock() }
        return encodeCache[key]
    }

    private func storeEncodeResult(_ result: MEMessageEncodingResult, for key: String) {
        cacheLock.lock()
        encodeCache[key] = result
        cacheLock.unlock()
    }

    func clearUUIDCache() {
        cacheLock.lock()
        encodeCache.removeAll()
        decodeCache.removeAll()
        Self.reviews.removeAll()
        cacheLock.unlock()
    }

    private nonisolated static func logNSError(_ error: NSError, prefix: StaticString) {
        log.error("\(prefix, privacy: .public) domain=\(error.domain, privacy: .public) code=\(error.code)")
    }

    private nonisolated static func encodeCacheKey(
        messageUUID: String,
        messageData: Data,
        shouldSign: Bool,
        shouldEncrypt: Bool,
        signerFingerprint: String?,
        recipients: EncryptionRecipients
    ) -> String {
        let contentHash = SHA256.hash(data: messageData)
            .map { String(format: "%02x", $0) }
            .joined()
        let signer = signerFingerprint?.uppercased() ?? ""
        let components = [
            messageUUID,
            contentHash,
            String(shouldSign),
            String(shouldEncrypt),
            signer,
            recipients.visible.joined(separator: ","),
            recipients.hidden.joined(separator: ",")
        ]
        let keyMaterial = Data(components.map { "\($0.utf8.count):\($0)" }.joined().utf8)
        return SHA256.hash(data: keyMaterial).map { String(format: "%02x", $0) }.joined()
    }


    // MARK: - Encoding (outgoing)

    func getEncodingStatus(for message: MEMessage, composeContext: MEComposeContext, completionHandler: @escaping (MEOutgoingMessageEncodingStatus) -> Void) {
        // If we already know whether the host app is reachable, respond immediately.
        if let available = HostAppReachability.shared.isAvailable {
            completionHandler(Self.encodingStatus(hostAvailable: available))
            return
        }

        // Unknown state — only one caller should ping; the rest return optimistic
        // status for now (the banner in the compose panel covers the gap).
        guard HostAppReachability.shared.beginCheckIfNeeded() else {
            completionHandler(Self.encodingStatus(hostAvailable: true))
            return
        }

        // The fixed ping() fails fast when the host app is offline (sub-second).
        Task {
            let available: Bool
            do {
                _ = try await GPGService.shared.ping()
                available = true
            } catch {
                available = false
            }
            HostAppReachability.shared.isAvailable = available
            completionHandler(Self.encodingStatus(hostAvailable: available))
        }
    }

    private static func encodingStatus(hostAvailable: Bool) -> MEOutgoingMessageEncodingStatus {
        if hostAvailable {
            // Don't populate addressesFailingEncryption here — that causes Mail to
            // show a popup mid-composition when a recipient's key hasn't loaded yet.
            return MEOutgoingMessageEncodingStatus(
                canSign: true, canEncrypt: true, securityError: nil,
                addressesFailingEncryption: [])
        } else {
            return MEOutgoingMessageEncodingStatus(
                canSign: false, canEncrypt: false,
                securityError: GPGXPCError.make(.hostAppNotRunning,
                    message: "MailGPG host app is not running. Please open it to enable GPG operations."),
                addressesFailingEncryption: [])
        }
    }

    func encode(_ message: MEMessage, composeContext: MEComposeContext, completionHandler: @escaping (MEMessageEncodingResult) -> Void) {
        let shouldSign    = composeContext.shouldSign
        let shouldEncrypt = composeContext.shouldEncrypt

        log.info("encode called — shouldSign=\(shouldSign) shouldEncrypt=\(shouldEncrypt)")

        // Record intent before either pass-through path. A plaintext autosave
        // can replace Message-ID even when both security switches are off.
        if message.state == .draft {
            DraftEncryptionGuard.shared.observe(
                context: composeContext.contextID, headers: message.headers,
                encrypted: shouldEncrypt || composeContext.isEncrypted, saving: true)
        }

        guard shouldSign || shouldEncrypt else {
            log.info("encode: no sign/encrypt requested — passing through unchanged")
            completionHandler(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
            return
        }

        guard let body = message.rawData else {
            log.error("encode: message.rawData is nil — cannot sign/encrypt")
            completionHandler(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
            return
        }

        log.info("encode: rawData size=\(body.count) bytes")

        // UUID-based cache: return a previous encode result for subsequent calls
        // with the same message UUID. This reduces 3 GPG calls to 1.
        // IMPORTANT: Skip caching for auto-saved drafts — they contain partial data
        // (X-Apple-Mail-Remote-Attachments: YES means attachments are server-side
        // references, not inlined). If we cache the draft result, the actual send
        // (which has full attachments inlined → much larger rawData) would get the
        // smaller draft result back, causing Mail to freeze.
        let messageUUID = header("x-universally-unique-identifier", in: message)
        // Auto-saved drafts have X-Apple-Mail-Remote-Attachments: YES — attachments
        // are server-side references, not inlined. Encrypting this partial message
        // wastes a large GPG call and the encrypted draft body is useless (attachment
        // refs become encrypted gibberish). Skip encoding entirely for auto-saves so
        // only the actual send (with all attachments inlined) goes through GPG.
        let isAutoSave = header("x-apple-auto-saved", in: message) != nil
                      || header("x-apple-mail-remote-attachments", in: message) != nil
        if isAutoSave {
            log.info("encode: auto-save draft detected — passing through unchanged")
            completionHandler(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
            return
        }

        let senderEmail = message.fromAddress.bareAddress
        let state = sessionState(for: message)
        let visibleAddresses = Set((message.toAddresses + message.ccAddresses).map(\.bareAddress))
        let addresses = visibleAddresses.union(message.bccAddresses.map(\.bareAddress))
        var recipients: [String: String] = [:]
        if shouldEncrypt {
            // Exclude stale entries for recipients removed from To, Cc or Bcc.
            for email in addresses {
                if let key = state?.recipientKeys[email], key.canEncryptTo(email) {
                    recipients[email] = key.fingerprint
                }
            }
            let missingEmails = addresses.filter {
                recipients[$0] == nil && state?.recipientKeyStatus[$0] != .loading
            }
            let loadingEmails = addresses
                .filter { state?.recipientKeyStatus[$0] == .loading }

            if !missingEmails.isEmpty {
                let list = missingEmails.joined(separator: ", ")
                log.error("encode: encryption requested but \(missingEmails.count) recipient key(s) are missing")
                completionHandler(MEMessageEncodingResult(
                    encodedMessage: nil,
                    signingError: nil,
                    encryptionError: NSError(
                        domain: "com.mahaupt.mailgpg", code: 3,
                        userInfo: [NSLocalizedDescriptionKey:
                            "The following recipients don't have a public key:\n\(list)\n\n" +
                            "Turn off encryption to send without it, or add the missing keys."])))
                return
            }

            if !loadingEmails.isEmpty {
                let list = loadingEmails.joined(separator: ", ")
                log.warning("encode: key lookup still in progress for \(loadingEmails.count) recipient(s)")
                completionHandler(MEMessageEncodingResult(
                    encodedMessage: nil,
                    signingError: nil,
                    encryptionError: NSError(
                        domain: "com.mahaupt.mailgpg", code: 4,
                        userInfo: [NSLocalizedDescriptionKey:
                            "Still looking up keys for:\n\(list)\n\nPlease try again in a moment."])))
                return
            }
        }

        Task {
            do {
                let encodedData: MEEncodedOutgoingMessage

                // Look up the sender's secret key for signing and/or encrypting
                // to the sender's own key (so the sent copy stays readable).
                log.info("encode: fetching secret keys via XPC…")
                let secretKeys = try await GPGService.shared.listSecretKeys()
                let defaultFingerprint = await GPGService.shared.getDefaultSigningKey()
                func senderKey(for use: KeyInfo.SenderUse) async throws -> KeyInfo {
                    let overrides = await GPGService.shared.senderOverrides(for: use)
                    guard let key = KeyInfo.selectSenderKey(
                        for: use, from: secretKeys, senderEmail: senderEmail,
                        defaultFingerprint: defaultFingerprint, overrides: overrides) else {
                        let purpose = use == .signing ? "signing" : "sent copy encryption"
                        throw GPGXPCError.make(.keyNotFound, message:
                            "No unique usable key for \(purpose) for \(senderEmail). Select one in Manage Keys → My Keys.")
                    }
                    return key
                }

                let signerKey = shouldSign ? try await senderKey(for: .signing) : nil
                let keys: EncryptionRecipients
                if shouldEncrypt {
                    let ownKey = try await senderKey(for: .sentCopy)
                    keys = EncryptionRecipients(keys: recipients, visibleAddresses: visibleAddresses,
                                                sender: ownKey.fingerprint)
                    // Recheck local eligibility and pins even on a cached retry.
                    let publicKeys = try await GPGService.shared.listPublicKeys()
                    try KeyInfo.validateRecipients(recipients, against: publicKeys)
                    try await GPGService.shared.validatePins(recipients)
                } else {
                    keys = .signingOnly
                }
                let encodeCacheKey = messageUUID.map {
                    Self.encodeCacheKey(
                        messageUUID: $0,
                        messageData: body,
                        shouldSign: shouldSign,
                        shouldEncrypt: shouldEncrypt,
                        signerFingerprint: signerKey?.fingerprint,
                        recipients: keys)
                }
                if let cached = self.cachedEncodeResult(for: encodeCacheKey) {
                    log.info("encode: matching cache hit (\(body.count) bytes)")
                    completionHandler(cached)
                    return
                }

                if let signerKey {
                    log.info("encode: signing with selected sender key")

                    if shouldEncrypt {
                        log.info("encode: sign+encrypt to \(keys.visible.count + keys.hidden.count) recipient(s)")
                        encodedData = MEEncodedOutgoingMessage(
                            rawData: try await GPGService.shared.signAndEncrypt(
                                data: body, signerKeyID: signerKey.fingerprint,
                                recipients: keys),
                            isSigned: true, isEncrypted: true)
                        log.info("encode: sign+encrypt succeeded")
                    } else {
                        encodedData = MEEncodedOutgoingMessage(
                            rawData: try await GPGService.shared.sign(
                                data: body, signerKeyID: signerKey.fingerprint),
                            isSigned: true, isEncrypted: false)
                        log.info("encode: sign succeeded")
                    }
                } else {
                    log.info("encode: encrypt-only to \(keys.visible.count + keys.hidden.count) recipient(s)")
                    encodedData = MEEncodedOutgoingMessage(
                        rawData: try await GPGService.shared.encrypt(
                            data: body, recipients: keys),
                        isSigned: false, isEncrypted: true)
                    log.info("encode: encrypt succeeded")
                }

                if shouldEncrypt {
                    try await GPGService.shared.recordSuccessfulEncryption(recipients)
                }

                let encodeResult = MEMessageEncodingResult(encodedMessage: encodedData, signingError: nil, encryptionError: nil)

                // Keep encode retries keyed by UUID, but bind decoded results to
                // the encoded bytes rather than sender-controlled message headers.
                if let encodeCacheKey {
                    self.storeEncodeResult(encodeResult, for: encodeCacheKey)
                }
                let status = SecurityStatus.outgoing(
                    encrypted: shouldEncrypt, signed: shouldSign, senderKey: signerKey,
                    sender: senderEmail)
                if let decoded = Self.makeDecodedMessage(data: body, status: status,
                                                         wasEncrypted: shouldEncrypt) {
                    self.decodeCache.store(decoded, for: Self.contentKey(encodedData.rawData))
                }

                log.info("encode: calling completionHandler with \(encodedData.rawData.count) bytes")
                completionHandler(encodeResult)

            } catch {
                let nsError = error as NSError
                Self.logNSError(nsError, prefix: "encode: failed")
                completionHandler(MEMessageEncodingResult(
                    encodedMessage: nil,
                    signingError: shouldSign ? nsError : nil,
                    encryptionError: shouldEncrypt ? nsError : nil))
            }
        }
    }

    // MARK: - Session lookup

    /// Finds the ComposeSessionState for an outgoing message by reading the
    /// X-MailGPG-SessionID header that ComposeSessionHandler injects.
    /// Falls back to singleActiveState so single-window use always works.
    /// Uses case-insensitive lookup because Mail normalises header capitalisation.
    private func sessionState(for message: MEMessage) -> ComposeSessionState? {
        if let idString = header("x-mailgpg-sessionid", in: message),
           let uuid = UUID(uuidString: idString) {
            return ComposeStateStore.shared.state(for: uuid)
        }
        return ComposeStateStore.shared.singleActiveState
    }

    /// Case-insensitive header lookup.
    /// Mail normalises header key capitalisation (RFC 2822 keys are case-insensitive),
    /// so direct dictionary access by the original key name is unreliable.
    private func header(_ name: String, in message: MEMessage) -> String? {
        guard let headers = message.headers else { return nil }
        guard let key = headers.keys.first(where: { $0.lowercased() == name }) else { return nil }
        return headers[key]?.first
    }

    // MARK: - Decoding (incoming)

    /// Extract a header value from raw RFC 2822 message data (case-insensitive).
    private nonisolated static func headerValue(_ name: String, in data: Data) -> String? {
        let headerData = headerBlock(in: data)
        guard let headerStr = String(data: headerData, encoding: .utf8) else { return nil }
        let target = name.lowercased() + ":"
        for line in headerStr.components(separatedBy: "\n") {
            let trimmed = line.hasSuffix("\r") ? String(line.dropLast()) : line
            if trimmed.lowercased().hasPrefix(target) {
                return trimmed.dropFirst(target.count).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    /// Decode RFC 2047 encoded words (e.g. `=?UTF-8?Q?verschl=C3=BCsselter?=`) in a header value.
    private nonisolated static func decodeMIMEWords(_ value: String) -> String {
        let pattern = #"=\?([^?]+)\?([BbQq])\?([^?]*)\?="#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return value }
        var result = value
        for match in regex.matches(in: value, range: NSRange(value.startIndex..., in: value)).reversed() {
            guard let fullRange    = Range(match.range,        in: value),
                  let charsetRange = Range(match.range(at: 1), in: value),
                  let encRange     = Range(match.range(at: 2), in: value),
                  let textRange    = Range(match.range(at: 3), in: value) else { continue }
            let charset  = String(value[charsetRange])
            let encoding = String(value[encRange]).uppercased()
            let text     = String(value[textRange])
            let strEnc   = String.Encoding(rawValue:
                CFStringConvertEncodingToNSStringEncoding(
                    CFStringConvertIANACharSetNameToEncoding(charset as CFString)))
            var data: Data?
            if encoding == "B" {
                data = Data(base64Encoded: text, options: .ignoreUnknownCharacters)
            } else { // Q-encoding: walk bytes, _ is space, =XX is hex byte
                var bytes = [UInt8](); var i = text.startIndex
                while i < text.endIndex {
                    if text[i] == "=", let j = text.index(i, offsetBy: 3, limitedBy: text.endIndex),
                       let byte = UInt8(String(text[text.index(after: i)..<j]), radix: 16) {
                        bytes.append(byte); i = j
                    } else {
                        bytes.append(text[i] == "_" ? 0x20 : text[i].asciiValue ?? 0x3F)
                        i = text.index(after: i)
                    }
                }
                data = Data(bytes)
            }
            if let data, let decoded = String(data: data, encoding: strEnc) {
                result.replaceSubrange(result.range(of: String(value[fullRange]))!, with: decoded)
            }
        }
        return result
    }

    /// Return only the RFC 2822 header block. This stays small for normal mail and
    /// avoids decoding large message bodies just to decide whether MailGPG applies.
    private nonisolated static func headerBlock(in data: Data) -> Data.SubSequence {
        let eohRange = MIMEBoundary.separator(in: data)
        return eohRange.map { data[..<$0.lowerBound] } ?? data.prefix(4096)
    }

    func decodedMessage(forMessageData data: Data) -> MEDecodedMessage? {
        guard let kind = IncomingPGP.classify(data) else { return nil }
        let isEncrypted = kind != .signed
        do {
            // Decryption may involve an interactive passphrase prompt.
            return try decodeCache.decode(key: Self.contentKey(data), timeout: isEncrypted ? 60 : 5) { finish in
                Task.detached {
                    if isEncrypted {
                        await Self.decrypt(data, mixedInline: kind == .mixedInline, finish: finish)
                    } else {
                        await Self.verify(data, finish: finish)
                    }
                }
            }
        } catch {
            log.error("MailKit decode timed out; a late result can still be cached")
            return nil
        }
    }

    private static func verify(_ data: Data, finish: @escaping (MEDecodedMessage?) -> Void) async {
        guard let message = SignedMessage(data) else { finish(nil); return }
        let sender = SenderAddress.extract(from: data)
        await GPGService.shared.verify(message) { reply in
            let status: SecurityStatus
            switch reply {
            case .success(let raw):
                status = raw.checkingSenderIdentity(from: sender)
            case .failure(let error):
                Self.logNSError(error as NSError, prefix: "decodedMessage: verify error")
                guard GPGXPCError(nsError: error) == .gpgFailed else { finish(nil); return }
                status = .signatureInvalid(reason: error.localizedDescription)
            }
            // Keep the detached signature out of Mail's attachment index (#20).
            finish(Self.makeDecodedMessage(data: message.displayData, status: status, original: data))
        }
    }

    private static func decrypt(_ data: Data, mixedInline: Bool, finish: @escaping (MEDecodedMessage?) -> Void) async {
        await GPGService.shared.decrypt(data: data) { reply in
            do {
                let (plaintext, rawStatus) = try reply.get()
                let status = rawStatus.checkingSenderIdentity(from: SenderAddress.extract(from: data))
                // Check for protected subject (RFC 3156 / Memory Hole):
                // if the outer subject is a placeholder like "..." and the
                // decrypted message has a real subject, show it via banner.
                let outerSubject = Self.headerValue("subject", in: data)
                let innerSubject = Self.headerValue("subject", in: plaintext)
                let banner: MEDecodedMessageBanner?
                if mixedInline {
                    banner = MEDecodedMessageBanner(
                        title: "Only the framed PGP block was decrypted. Any signature applies only to that block.",
                        primaryActionTitle: "", dismissable: false)
                } else if let inner = innerSubject,
                   let outer = outerSubject,
                   outer == "..." && inner != outer {
                    banner = MEDecodedMessageBanner(
                        title: "🔒 Subject: \(Self.decodeMIMEWords(inner))",
                        primaryActionTitle: "",
                        dismissable: false)
                } else {
                    banner = nil
                }
                finish(Self.makeDecodedMessage(data: plaintext, status: status, original: data, wasEncrypted: true, banner: banner))
            } catch {
                DecryptionDiagnostics.record(GPGXPCError(nsError: error) ?? .gpgFailed)
                Self.logNSError(error as NSError, prefix: "decodedMessage: decrypt error")
                finish(nil)
            }
        }
    }

    /// - Parameter wasEncrypted: `true` when returning decrypted plaintext,
    ///   so `MEMessageSecurityInformation.isEncrypted` is set correctly even
    ///   when the status isn't `.encrypted` (e.g. `.signed` after decrypt).
    static nonisolated func makeDecodedMessage(
        data: Data, status: SecurityStatus, original: Data? = nil,
        wasEncrypted: Bool = false, banner: MEDecodedMessageBanner? = nil
    ) -> MEDecodedMessage? {
        let meSigners: [MEMessageSigner] = {
            switch status {
            case .signed(let signers), .encrypted(let signers):
                return signers.map {
                    MEMessageSigner(emailAddresses: [MEEmailAddress(rawString: $0.email)], signatureLabel: $0.keyID, context: nil)
                }
            default: return []
            }
        }()

        let isEncrypted: Bool = {
            if case .encrypted = status { return true }
            return wasEncrypted
        }()

        let securityInfo = MEMessageSecurityInformation(
            signers: meSigners,
            isEncrypted: isEncrypted,
            signingError: { if case .signatureInvalid(let r) = status { return NSError(domain: "MailGPG", code: 1, userInfo: [NSLocalizedDescriptionKey: r]) }; return nil }(),
            encryptionError: { if case .decryptionFailed(let r) = status { return NSError(domain: "MailGPG", code: 2, userInfo: [NSLocalizedDescriptionKey: r]) }; return nil }()
        )

        if case .keyNotFound(let keyID) = status, let original {
            let digest = contentKey(original)
            reviews.store(.pending(original, keyID: keyID), for: digest)
            let context = try? JSONEncoder().encode(MissingSignature(digest: digest, keyID: keyID))
            let title = [banner?.title, "Open signature details to check the signing key."]
                .compactMap { $0 }.joined(separator: " — ")
            let details = MEDecodedMessageBanner(title: title, primaryActionTitle: "Signature Details",
                                                 dismissable: false)
            return MEDecodedMessage(data: data, securityInformation: securityInfo, context: context, banner: details)
        }
        let context = try? JSONEncoder().encode(status)
        if let banner {
            return MEDecodedMessage(data: data, securityInformation: securityInfo, context: context, banner: banner)
        }
        return MEDecodedMessage(data: data, securityInformation: securityInfo, context: context)
    }

    // MARK: - UI

    func extensionViewController(signers messageSigners: [MEMessageSigner]) -> MEExtensionViewController? {
        // Try to decode the full status from the context Data attached to each signer.
        // (We encode SecurityStatus as JSON context in makeDecodedMessage.)
        if let context = messageSigners.first?.context,
           let status = try? JSONDecoder().decode(SecurityStatus.self, from: context) {
            return SecurityDetailViewController(status: status)
        }
        // Fallback: build a .signed status from the signer labels MailKit provides.
        let signers = messageSigners.compactMap { s -> Signer? in
            guard let email = s.emailAddresses.first?.rawString else { return nil }
            return Signer(email: email, keyID: s.label, fingerprint: s.label, trustLevel: .unknown)
        }
        return SecurityDetailViewController(status: .signed(signers: signers))
    }

    func extensionViewController(messageContext context: Data) -> MEExtensionViewController? {
        if let missing = try? JSONDecoder().decode(MissingSignature.self, from: context) {
            let digest = missing.digest
            let status = SecurityStatus.keyNotFound(keyID: missing.keyID)
            switch Self.reviews.value(for: digest) {
            case .checked(let result):
                return SecurityDetailViewController(status: result)
            case .pending(let data, let id) where id == missing.keyID:
                return SecurityDetailViewController(status: status) {
                    let result = try await GPGService.shared.fetchAndVerify(data: data, keyID: id)
                    // A newly imported key may also verify other cached messages.
                    self.decodeCache.removeAll()
                    if case .keyNotFound = result { return result }
                    Self.reviews.store(.checked(result), for: digest)
                    return result
                }
            default:
                return SecurityDetailViewController(status: status)
            }
        }
        guard let status = try? JSONDecoder().decode(SecurityStatus.self, from: context) else {
            return SecurityDetailViewController(status: .plain)
        }
        return SecurityDetailViewController(status: status)
    }

    func primaryActionClicked(forMessageContext context: Data, completionHandler: @escaping (MEExtensionViewController?) -> Void) {
        completionHandler(extensionViewController(messageContext: context))
    }
}
