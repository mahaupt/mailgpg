import CryptoKit
import Foundation

/// A saved encryption request survives both a new compose context and a new
/// Message-ID on the next save. A missing or unfamiliar ID never authorizes
/// a downgrade of an already protected context.
@MainActor
final class DraftEncryptionGuard {
    static let shared = DraftEncryptionGuard()

    private let uuidHeader = "x-universally-unique-identifier"
    private let defaults: UserDefaults
    private let key = "protectedDraftIdentifiers.v1"
    private var protectedContexts: Set<UUID> = []
    private var saved: [String]

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        saved = defaults.stringArray(forKey: key) ?? []
    }

    /// Keep a bounded, local history. Mail can omit the UUID on reopen, and
    /// replace Message-ID when editing. Never store addresses or message text.
    private func identifiers(_ headers: [String: [String]]?) -> [String] {
        guard let headers else { return [] }
        return ["message-id", uuidHeader].compactMap { name in
            guard let value = headers.first(where: { $0.key.lowercased() == name })?.value.first?
                .trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
            let normalized = name == uuidHeader ? value.lowercased() : value
            let digest = SHA256.hash(data: Data((name + ":" + normalized).utf8))
            return Data(digest).base64EncodedString()
        }
    }

    func observe(context: UUID, headers: [String: [String]]?, encrypted: Bool, saving: Bool) {
        let ids = identifiers(headers)
        guard encrypted || protectedContexts.contains(context) || ids.contains(where: saved.contains) else { return }
        protectedContexts.insert(context)
        guard saving, !ids.isEmpty else { return }

        // Refresh the UUID along with the revision so frequent autosaves of
        // one draft cannot evict its stable identifier.
        saved.removeAll(where: ids.contains)
        saved.append(contentsOf: ids)
        saved = Array(saved.suffix(4096))
        defaults.set(saved, forKey: key)
    }

    func blocksSend(context: UUID, shouldEncrypt: Bool, rawMessage: @autoclosure () -> Data? = nil) -> Bool {
        guard !shouldEncrypt else { return false }
        if protectedContexts.contains(context) { return true }

        // At send time Mail may expose its stable UUID only in the raw headers.
        // Never interpret a quoted header in the body as a draft identifier.
        guard !saved.isEmpty, let data = rawMessage() else { return false }
        let prefix = data.prefix(64 * 1024)
        guard let separator = MIMEBoundary.separator(in: prefix) else { return false }
        for line in prefix[..<separator.lowerBound].split(separator: 10) {
            let field = String(decoding: line, as: UTF8.self)
            guard field.lowercased().hasPrefix(uuidHeader + ":") else { continue }
            let value = String(field.dropFirst(uuidHeader.count + 1))
            return identifiers([uuidHeader: [value]]).contains(where: saved.contains)
        }
        return false
    }

    func end(context: UUID) {
        protectedContexts.remove(context)
    }
}
