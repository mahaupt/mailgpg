// ComposeSessionHandler.swift
// MailGPGExtension

import MailKit
import os

private let log = Logger(subsystem: "com.mahaupt.mailgpg", category: "compose")

extension MEEmailAddress {
    /// Bare email address, stripped of any RFC 2822 display name and angle brackets.
    /// e.g. "Marcel Haupt <marcel.haupt@proton.me>" → "marcel.haupt@proton.me"
    var bareAddress: String {
        let raw = rawString.trimmingCharacters(in: .whitespaces)
        if let lt = raw.firstIndex(of: "<"),
           let gt = raw.lastIndex(of: ">"), lt < gt {
            return String(raw[raw.index(after: lt)..<gt]).lowercased()
        }
        return raw.lowercased()
    }
}

class ComposeSessionHandler: NSObject, MEComposeSessionHandler {

    // MARK: - Session lifecycle

    func mailComposeSessionDidBegin(_ session: MEComposeSession) {
        log.info("compose session began")
        ComposeStateStore.shared.register(session)
        let message = session.mailMessage
        let context = session.composeContext
        if message.state == .draft {
            let original = context.originalMessage
            let encryptedDraft = original?.state == .draft && original?.encryptionState == .encrypted
            DraftEncryptionGuard.shared.observe(
                context: context.contextID, headers: message.headers,
                encrypted: message.encryptionState == .encrypted || encryptedDraft, saving: false)
        }
    }

    func mailComposeSessionDidEnd(_ session: MEComposeSession) {
        log.info("compose session ended")
        DraftEncryptionGuard.shared.end(context: session.composeContext.contextID)
        ComposeStateStore.shared.remove(session.sessionID)
        MessageSecurityHandler.shared.clearUUIDCache()
    }

    // MARK: - Recipient annotations

    func annotateAddressesForSession(_ session: MEComposeSession) async -> [MEEmailAddress: MEAddressAnnotation] {
        guard let state = ComposeStateStore.shared.state(for: session.sessionID) else { return [:] }

        let addresses = session.mailMessage.allRecipientAddresses
        let shouldEncrypt = session.composeContext.shouldEncrypt
        var annotations: [MEEmailAddress: MEAddressAnnotation] = [:]
        var keyStatus: [String: RecipientKeyStatus] = [:]
        var recipientKeys: [String: KeyInfo] = [:]
        var localKeys: [KeyInfo]?

        // Mark all as loading immediately so the UI shows spinners right away.
        for address in addresses {
            keyStatus[address.bareAddress] = .loading
            annotations[address] = .success(withLocalizedDescription: "Checking key…")
        }
        await MainActor.run { state.recipientKeyStatus = keyStatus }

        if !shouldEncrypt {
            do {
                localKeys = try await GPGService.shared.listPublicKeys()
            } catch {
                for address in addresses {
                    let email = address.bareAddress
                    keyStatus[email] = .notFound
                    annotations[address] = .warning(withLocalizedDescription: "Local key lookup failed")
                }

                await MainActor.run {
                    state.recipientKeyStatus = keyStatus
                    state.recipientKeys = [:]
                }
                return annotations
            }
        }

        // Look up each recipient's public key via XPC → GPG.
        for address in addresses {
            let email = address.bareAddress
            do {
                let pinned = await GPGService.shared.pinnedFingerprint(for: email)
                var key = shouldEncrypt
                    ? try await GPGService.shared.lookupKey(email: email)
                    : localKeys?.first { $0.canEncryptTo(email) }

                // GPG may return the old key first after an approved rotation.
                if let pinned, key?.fingerprint.uppercased() != pinned {
                    if localKeys == nil {
                        localKeys = try await GPGService.shared.listPublicKeys()
                    }
                    if let preferred = localKeys?.first(where: {
                        $0.fingerprint.uppercased() == pinned && $0.canEncryptTo(email)
                    }) {
                        key = preferred
                    }
                }

                if let key, key.canEncryptTo(email) {
                    if let pinned, pinned != key.fingerprint.uppercased() {
                        keyStatus[email] = .keyChanged
                        recipientKeys[email] = key
                        annotations[address] = .warning(withLocalizedDescription:
                            "Key changed (was \(String(pinned.suffix(8))), now \(key.keyID))")
                    } else {
                        keyStatus[email] = .found
                        recipientKeys[email] = key
                        annotations[address] = .success(withLocalizedDescription: "Key: \(key.keyID)")
                    }
                } else {
                    keyStatus[email] = .notFound
                    let message = shouldEncrypt ? "No public key" : "No local public key"
                    annotations[address] = .warning(withLocalizedDescription: message)
                }
            } catch {
                keyStatus[email] = .notFound
                let message = shouldEncrypt ? "Key lookup failed" : "Local key lookup failed"
                annotations[address] = .warning(withLocalizedDescription: message)
            }
        }

        await MainActor.run {
            state.recipientKeyStatus = keyStatus
            state.recipientKeys = recipientKeys
        }
        return annotations
    }

    // MARK: - View controller

    func viewController(for session: MEComposeSession) -> MEExtensionViewController {
        let state = ComposeStateStore.shared.state(for: session.sessionID) ?? ComposeStateStore.shared.register(session)
        return ComposeSessionViewController(state: state)
    }

    // MARK: - Headers

    func additionalHeaders(for session: MEComposeSession) -> [String: [String]] {
        // X-MailGPG-SessionID lets MessageSecurityHandler.encode() look up the
        // correct ComposeSessionState even when multiple compose windows are open.
        // MEMessageSecurityHandler only receives MEMessage + MEComposeContext, with
        // no direct reference to the originating MEComposeSession — the header is
        // the only clean bridge between the two handler types.
        return [
            "X-MailGPG-SessionID": [session.sessionID.uuidString]
        ]
    }

    // MARK: - Send gate

    func allowMessageSendForSession(_ session: MEComposeSession, completion: @escaping (Error?) -> Void) {
        // Mail can skip encode() entirely when sending with the padlock off.
        let context = session.composeContext
        let guardState = DraftEncryptionGuard.shared
        guardState.observe(context: context.contextID, headers: session.mailMessage.headers,
                           encrypted: false, saving: false)
        if guardState.blocksSend(context: context.contextID, shouldEncrypt: context.shouldEncrypt,
                                 rawMessage: session.mailMessage.rawData) {
            completion(NSError(domain: MEComposeSessionErrorDomain,
                               code: MEComposeSessionError.invalidHeaders.rawValue,
                               userInfo: [NSLocalizedDescriptionKey:
                                "This draft was marked for encryption. Sending now will expose the message without OpenPGP encryption. Cancel and turn on the padlock to encrypt it."]))
            return
        }
        completion(nil)
    }
}
