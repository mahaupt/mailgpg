// GPGServiceImpl+Parsing.swift
// MailGPG (host app only)

import Foundation

extension GPGServiceImpl {

    // MARK: - Colon-format key parser

    /// Parse the output of `gpg --with-colons [--list-keys | --list-secret-keys]`
    /// into an array of `KeyInfo` values.
    ///
    /// GPG's colon format (documented in `doc/DETAILS` in the GPG source):
    ///   type:validity:keylen:algo:keyid:created:expires:...:uid-or-fingerprint:
    ///
    /// Record types we care about:
    ///   sec / pub  — primary key line (starts a new key block)
    ///   fpr        — fingerprint (field 9)
    ///   uid        — user-id "Name (comment) <email>" (field 9)
    func parseColonOutput(_ output: String, wantSecretKeys: Bool) -> [KeyInfo] {
        var results: [KeyInfo] = []
        var inKey      = false
        var fingerprint = ""
        var keyID      = ""
        var validity   = ""
        var flags = ""
        var secretUses = Set<Character>()
        var missingEncryptionSubkey = false

        // Field 15 is "#" for missing secret material, "+" for local keys
        // or a token serial number for smartcards. A missing primary key
        // does not rule out a usable signing or encryption subkey.
        func collectSecretUses(_ fields: [String]) {
            guard fields.count > 11, !["r", "e", "i", "d"].contains(fields[1]),
                  !fields[11].contains("D") else { return }
            if let end = Double(fields[6]), end > 0, end <= Date().timeIntervalSince1970 { return }
            if fields[0].hasSuffix("#") || (fields.count > 14 && fields[14] == "#") {
                // GPG chooses the encryption subkey when given a primary fingerprint.
                if fields[0].hasPrefix("ssb") && fields[11].contains("e") {
                    missingEncryptionSubkey = true
                }
                return
            }
            secretUses.formUnion(fields[11])
        }
        var ownertrust = ""   // field[8]: explicitly-set owner trust — source of TrustLevel
        var expiry     = ""
        var activeUIDs: [(name: String, email: String)] = []
        var firstName: String?
        var uidValidity: [String: TrustLevel] = [:]

        func flushKey() {
            guard inKey, !fingerprint.isEmpty, let firstName else { return }
            let primaryName = activeUIDs.first(where: { !$0.name.isEmpty })?.name ?? firstName

            let uniqueEmails = activeUIDs.map { $0.email }
            let primaryEmail = uniqueEmails.first ?? ""

            let fp  = fingerprint
            let kid = fp.count >= 8 ? String(fp.suffix(8)) : keyID
            // GPG timestamps are Unix epoch strings; empty string means "no expiry".
            let expiryDate = Double(expiry).flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0) : nil }
            let active = !["r", "e", "i", "d"].contains(validity) && !flags.contains("D")
            let capabilities = KeyInfo.Capabilities(
                sign: active && flags.contains("S") && secretUses.contains("s"),
                encrypt: active && flags.contains("E"),
                decrypt: active && secretUses.contains("e") && !missingEncryptionSubkey)
            // GPG ownertrust field uses 'n' (not trusted) which has no direct rawValue
            // in TrustLevel — map it to .none explicitly.
            let trust: TrustLevel = ownertrust == "n" ? .none
                                  : TrustLevel(rawValue: ownertrust) ?? .unknown
            let validityLevel: TrustLevel = validity == "n" ? .none
                                          : TrustLevel(rawValue: validity) ?? .unknown

            var key = KeyInfo(
                fingerprint: fp,
                keyID:       kid,
                email:       primaryEmail,
                emails:      uniqueEmails,
                name:        primaryName,
                trustLevel:  trust,
                validity:    validityLevel,
                hasSecretKey: wantSecretKeys,
                expiresAt:   expiryDate,
                isRevoked:   validity == "r",
                capabilities: capabilities
            )
            key.uidValidity = uidValidity
            results.append(key)

            inKey = false
            fingerprint = ""
            activeUIDs = []
        }

        for raw in output.components(separatedBy: "\n") {
            let line = raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
            let f    = line.components(separatedBy: ":")
            guard let type = f.first else { continue }

            switch type {
            case "sec"  where wantSecretKeys,   // secret key available locally
                 "sec#" where wantSecretKeys,    // unavailable primary key
                 "pub"  where !wantSecretKeys:
                flushKey()
                inKey       = true
                keyID       = f.count > 4 ? f[4] : ""
                validity    = f.count > 1 ? f[1] : ""
                ownertrust  = f.count > 8 ? f[8] : ""
                expiry      = f.count > 6 ? f[6] : ""
                flags = f.count > 11 ? f[11] : ""
                secretUses = []
                missingEncryptionSubkey = false
                if wantSecretKeys { collectSecretUses(f) }
                fingerprint = ""
                activeUIDs  = []
                firstName = nil
                uidValidity = [:]

            case "pub" where wantSecretKeys,
                 "sec" where !wantSecretKeys,
                 "sec#" where !wantSecretKeys:
                flushKey()
                // A bare `pub` record inside --list-secret-keys output means
                // we've moved past the secret key block — stop collecting.
                inKey = false

            case "ssb", "ssb#":
                if inKey && wantSecretKeys { collectSecretUses(f) }

            case "fpr" where inKey && fingerprint.isEmpty:
                fingerprint = f.count > 9 ? f[9] : ""

            case "uid" where inKey && !fingerprint.isEmpty:
                guard f.count > 9 else { continue }
                let uidState = f[1]
                let uid = f[9]
                let parsed = parseUID(uid)
                if firstName == nil { firstName = parsed.name }
                guard !["r", "e", "i", "d"].contains(uidState) else { continue }
                if let expiry = Double(f[6]), expiry > 0, expiry <= Date().timeIntervalSince1970 {
                    continue
                }
                let address = (parsed.email.isEmpty ? uid : parsed.email)
                    .trimmingCharacters(in: .whitespaces)
                guard let email = SenderAddress.mailbox(address) else { continue }
                guard uidValidity[email] == nil else { continue }
                activeUIDs.append((parsed.name, address))
                uidValidity[email] = uidState == "n" ? TrustLevel.none
                    : TrustLevel(rawValue: uidState) ?? .unknown

            default: break
            }
        }
        flushKey()
        return results
    }

    /// Parse a GPG user-ID string in the form `"Name (comment) <email>"`.
    func parseUID(_ uid: String) -> (name: String, email: String) {
        if let lt = uid.lastIndex(of: "<"),
           let gt = uid.lastIndex(of: ">"), lt < gt {
            let email = String(uid[uid.index(after: lt)..<gt])
            var name  = String(uid[..<lt]).trimmingCharacters(in: .whitespaces)
            // Drop "(comment)" portion if present.
            if let paren = name.firstIndex(of: "(") {
                name = String(name[..<paren]).trimmingCharacters(in: .whitespaces)
            }
            return (name, email)
        }
        return (uid, "")
    }

    // MARK: - GPG status parsers

    /// Read the entire private status stream before trusting plaintext.
    /// A missing key for one recipient is normal if another key succeeded.
    func decryptionFailure(status: String, exitCode: Int32) -> GPGXPCError? {
        var okay = false
        var failed = false
        var reason: GPGXPCError?
        for line in status.components(separatedBy: "\n") {
            let fields = statusFields(of: line)
            switch fields.first {
            case "BADMDC", "ERRMDC": return .integrityFailure
            case "DECRYPTION_FAILED": failed = true
            case "DECRYPTION_OKAY": okay = true
            case "NO_SECKEY": reason = reason ?? .missingSecretKey
            case "NODATA": reason = reason ?? .incompleteMessage
            case "ERROR", "FAILURE":
                guard fields.count >= 3, let code = UInt32(fields[2]) else { continue }
                // libgpg-error puts the source in the high bits.
                switch code & 0xffff {
                case 99, 198: reason = .promptCancelled
                case 77, 78, 257...281, 16383:
                    if reason != .promptCancelled { reason = .agentUnavailable }
                default: break
                }
            default: break
            }
        }
        if failed { return reason ?? .gpgFailed }
        if okay { return nil }
        return reason ?? (exitCode == 0 ? nil : .gpgFailed)
    }

    /// Parse the `[GNUPG:]` status lines captured from GPG's private status file.
    ///
    /// Key status tokens:
    ///   DECRYPTION_OKAY           — successfully decrypted
    ///   GOODSIG <keyID> <name>    — a signature candidate, paired with VALIDSIG
    ///   BADSIG  <keyID> <name>    — signature present but invalid (tampered?)
    ///   NO_PUBKEY <keyID>         — can't verify: public key not in keychain
    func parseDecryptStatus(status: String) -> SecurityStatus {
        var pending: (email: String, keyID: String)?
        var signers: [Signer] = []
        var isEncrypted = false
        var invalidSignature: String?

        for line in status.components(separatedBy: "\n") {
            let fields = statusFields(of: line)
            guard let keywordField = fields.first else { continue }
            let keyword = String(keywordField)
            switch keyword {
            case "DECRYPTION_OKAY":
                isEncrypted = true
            case "GOODSIG":
                guard fields.count >= 3 else {
                    pending = nil
                    continue
                }
                let keyID = String(fields[1])
                let uid = fields.dropFirst(2).joined(separator: " ")
                let (_, email) = parseUID(String(uid))
                pending = (email, keyID)
            case "VALIDSIG":
                guard let signer = pending, fields.count >= 2 else { continue }
                signers.append(Signer(
                    email: signer.email,
                    keyID: signer.keyID,
                    fingerprint: String(fields[1]),
                    trustLevel: .unknown))
                pending = nil
            case "BADSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .signatureInvalid(reason: "Bad signature from key \(keyID)")
            case "ERRSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                invalidSignature = "Signature is not valid for key \(keyID) (ERRSIG)"
            case "REVKEYSIG", "EXPKEYSIG", "EXPSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .signatureInvalid(reason: "Signature is not valid for key \(keyID) (\(keyword))")
            case "NO_PUBKEY":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .keyNotFound(keyID: keyID)
            default:
                continue
            }
        }

        if let invalidSignature {
            return .signatureInvalid(reason: invalidSignature)
        }
        if isEncrypted { return .encrypted(signers: signers) }
        if !signers.isEmpty { return .signed(signers: signers) }
        return .plain
    }

    /// Parse status lines from `gpg --verify`, captured from its private status file.
    func parseVerifyStatus(status: String) -> SecurityStatus {
        var pending: (email: String, keyID: String)?
        var signers: [Signer] = []
        var invalidSignature: String?

        for line in status.components(separatedBy: "\n") {
            let fields = statusFields(of: line)
            guard let keywordField = fields.first else { continue }
            let keyword = String(keywordField)
            switch keyword {
            case "GOODSIG":
                guard fields.count >= 3 else {
                    pending = nil
                    continue
                }
                let uid = fields.dropFirst(2).joined(separator: " ")
                let (name, email) = parseUID(String(uid))
                pending = (email.isEmpty ? name : email, String(fields[1]))
            case "VALIDSIG":
                guard let signer = pending, fields.count >= 2 else { continue }
                signers.append(Signer(
                    email: signer.email,
                    keyID: signer.keyID,
                    fingerprint: String(fields[1]),
                    trustLevel: .unknown))
                pending = nil
            case "BADSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .signatureInvalid(reason: "Bad signature from key \(keyID)")
            case "ERRSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                invalidSignature = "Signature is not valid for key \(keyID) (ERRSIG)"
            case "REVKEYSIG", "EXPKEYSIG", "EXPSIG":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .signatureInvalid(reason: "Signature is not valid for key \(keyID) (\(keyword))")
            case "NO_PUBKEY":
                let keyID = fields.count >= 2 ? String(fields[1]) : "unknown"
                return .keyNotFound(keyID: keyID)
            default:
                continue
            }
        }

        if let invalidSignature {
            return .signatureInvalid(reason: invalidSignature)
        }
        if !signers.isEmpty {
            return .signed(signers: signers)
        }
        return .signatureInvalid(reason: "No valid signature found")
    }

    /// SIG_CREATED D <public-key algorithm> <hash algorithm> <class> <time> <fingerprint>
    func signatureAlgorithm(status: String) -> String? {
        let records = status.components(separatedBy: "\n").map { statusFields(of: $0) }
            .filter { $0.first == "SIG_CREATED" }
        guard records.count == 1, let fields = records.first,
              fields.count >= 7, fields[1] == "D" else { return nil }
        switch fields[3] {
        case "2": return "pgp-sha1"
        case "8": return "pgp-sha256"
        case "9": return "pgp-sha384"
        case "10": return "pgp-sha512"
        case "11": return "pgp-sha224"
        default: return nil
        }
    }

    private func statusFields(of line: String) -> [Substring] {
        let prefix = "[GNUPG:] "
        guard line.hasPrefix(prefix) else { return [] }
        return line.dropFirst(prefix.count).split(whereSeparator: { $0.isWhitespace })
    }

    func hasStatus(_ keyword: String, in status: String) -> Bool {
        status.components(separatedBy: "\n").contains {
            guard let statusKeyword = statusFields(of: $0).first else { return false }
            return String(statusKeyword) == keyword
        }
    }

    /// Look up each signer's trust level in the local keyring and return an
    /// updated `SecurityStatus` with the real `trustLevel` filled in.
    /// Falls back to `.unknown` for any key that can't be found locally.
    func enrichWithTrust(_ status: SecurityStatus) -> SecurityStatus {
        // A full signing-subkey fingerprint also selects its primary key in GPG.
        // Never fall back to the display UID from GOODSIG if this lookup fails.
        func identities(for fingerprint: String) -> [String: TrustLevel] {
            guard let fp = try? validatedKeyIdentifier(fingerprint, fieldName: "fingerprint", allowShort: false),
                  let (out, _, code) = try? gpg(Self.localVerificationOptions + ["--list-keys", "--with-colons",
                                                 "--fixed-list-mode", fp]),
                  code == 0, let listing = String(data: out, encoding: .utf8) else { return [:] }
            let keys = parseColonOutput(listing, wantSecretKeys: false)
            guard keys.count == 1, let key = keys.first, !key.isRevoked,
                  key.expiresAt.map({ $0 > Date() }) ?? true else { return [:] }
            return key.uidValidity ?? [:]
        }

        func enrich(_ signers: [Signer]) -> [Signer] {
            signers.map { signer in
                let addresses = identities(for: signer.fingerprint)
                return Signer(email: signer.email, keyID: signer.keyID,
                              fingerprint: signer.fingerprint,
                              trustLevel: addresses[signer.email.lowercased()] ?? .unknown,
                              uidValidity: addresses)
            }
        }
        switch status {
        case .encrypted(let signers): return .encrypted(signers: enrich(signers))
        case .signed(let signers):    return .signed(signers: enrich(signers))
        default:                      return status
        }
    }

    func extractFromEmail(from data: Data) -> String? {
        SenderAddress.extract(from: data)
    }

    /// Extract the fingerprint from `[GNUPG:] IMPORT_OK <flags> <fingerprint>` status output.
    func parseImportedFingerprint(from statusOutput: String) -> String? {
        for line in statusOutput.components(separatedBy: "\n") {
            let fields = statusFields(of: line)
            if fields.count >= 3, fields[0] == "IMPORT_OK" {
                return String(fields[2])
            }
        }
        return nil
    }
}
