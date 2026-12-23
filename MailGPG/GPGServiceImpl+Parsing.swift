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
        var validity   = ""   // field[1]: calculated key validity — used only for isRevoked
        var ownertrust = ""   // field[8]: explicitly-set owner trust — source of TrustLevel
        var expiry     = ""
        var activeUIDs: [(name: String, email: String)] = []
        var allUIDs: [(name: String, email: String)] = []

        func flushKey() {
            guard inKey, !fingerprint.isEmpty, !allUIDs.isEmpty else { return }

            let chosenUIDs = activeUIDs.isEmpty ? allUIDs : activeUIDs
            let primaryName = chosenUIDs.first(where: { !$0.name.isEmpty })?.name ?? chosenUIDs[0].name

            var uniqueEmails: [String] = []
            var seenEmails: Set<String> = []
            for entry in chosenUIDs where !entry.email.isEmpty {
                let lower = entry.email.lowercased()
                if seenEmails.insert(lower).inserted {
                    uniqueEmails.append(entry.email)
                }
            }
            let primaryEmail = uniqueEmails.first ?? ""

            let fp  = fingerprint
            let kid = fp.count >= 8 ? String(fp.suffix(8)) : keyID
            // GPG timestamps are Unix epoch strings; empty string means "no expiry".
            let expiryDate: Date? = Double(expiry).map { Date(timeIntervalSince1970: $0) }
            // GPG ownertrust field uses 'n' (not trusted) which has no direct rawValue
            // in TrustLevel — map it to .none explicitly.
            let trust: TrustLevel = ownertrust == "n" ? .none
                                  : TrustLevel(rawValue: ownertrust) ?? .unknown
            let validityLevel: TrustLevel = validity == "n" ? .none
                                          : TrustLevel(rawValue: validity) ?? .unknown

            results.append(KeyInfo(
                fingerprint: fp,
                keyID:       kid,
                email:       primaryEmail,
                emails:      uniqueEmails,
                name:        primaryName,
                trustLevel:  trust,
                validity:    validityLevel,
                hasSecretKey: wantSecretKeys,
                expiresAt:   expiryDate,
                isRevoked:   validity == "r"
            ))

            inKey = false
            fingerprint = ""
            activeUIDs = []
            allUIDs = []
        }

        for raw in output.components(separatedBy: "\n") {
            let line = raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
            let f    = line.components(separatedBy: ":")
            guard let type = f.first else { continue }

            switch type {
            case "sec"  where wantSecretKeys,   // secret key available locally
                 "sec#" where wantSecretKeys,    // stub only — key lives on smartcard/YubiKey
                 "pub"  where !wantSecretKeys:
                flushKey()
                inKey       = true
                keyID       = f.count > 4 ? f[4] : ""
                validity    = f.count > 1 ? f[1] : ""
                ownertrust  = f.count > 8 ? f[8] : ""
                expiry      = f.count > 6 ? f[6] : ""
                fingerprint = ""
                activeUIDs  = []
                allUIDs     = []

            case "pub" where wantSecretKeys,
                 "sec" where !wantSecretKeys,
                 "sec#" where !wantSecretKeys:
                flushKey()
                // A bare `pub` record inside --list-secret-keys output means
                // we've moved past the secret key block — stop collecting.
                inKey = false

            case "fpr" where inKey && fingerprint.isEmpty:
                fingerprint = f.count > 9 ? f[9] : ""

            case "uid" where inKey && !fingerprint.isEmpty:
                let uidValidity = f.count > 1 ? f[1] : ""
                let uid = f.count > 9 ? f[9] : ""
                let parsed = parseUID(uid)
                allUIDs.append(parsed)
                if uidValidity != "r" && uidValidity != "e" {
                    activeUIDs.append(parsed)
                }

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
        func trust(forFingerprint fp: String) -> TrustLevel {
            guard let fp = try? validatedKeyIdentifier(fp, fieldName: "fingerprint", allowShort: false)
            else { return .unknown }
            guard let (out, _, code) = try? gpg(["--list-keys", "--with-colons",
                                                  "--fixed-list-mode", fp]),
                  code == 0 else { return .unknown }
            // Use validity (lsign/web-of-trust result) rather than ownertrust so the
            // trust badge in the UI reflects whether the key has actually been verified.
            return parseColonOutput(String(data: out, encoding: .utf8) ?? "",
                                    wantSecretKeys: false).first?.validity ?? .unknown
        }
        func enrich(_ signers: [Signer]) -> [Signer] {
            signers.map { Signer(email: $0.email, keyID: $0.keyID,
                                 fingerprint: $0.fingerprint,
                                 trustLevel: trust(forFingerprint: $0.fingerprint)) }
        }
        switch status {
        case .encrypted(let signers): return .encrypted(signers: enrich(signers))
        case .signed(let signers):    return .signed(signers: enrich(signers))
        default:                      return status
        }
    }

    /// Extract the sender's email address from a raw RFC 2822 message's `From:` header.
    /// Handles both `"Name <email>"` and plain `"email"` forms.
    func extractFromEmail(from data: Data) -> String? {
        let str = String(data: data, encoding: .utf8) ?? ""
        for line in str.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix("from:") else { continue }
            let value = String(trimmed.dropFirst(5)).trimmingCharacters(in: .whitespaces)
            if let lt = value.firstIndex(of: "<"), let gt = value.firstIndex(of: ">"), lt < gt {
                return String(value[value.index(after: lt)..<gt])
            }
            if value.contains("@") { return value }
        }
        return nil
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
