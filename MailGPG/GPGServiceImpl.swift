// GPGServiceImpl.swift
// MailGPG (host app only)

import Foundation
import os

let log = Logger(subsystem: "com.mahaupt.mailgpg", category: "gpg")

/// Implements `GPGXPCProtocol` — the actual GPG operations run here in the
/// unsandboxed host app, which is allowed to spawn subprocesses.
///
/// One instance is created per incoming XPC connection by `GPGServiceListener`.
final class GPGServiceImpl: NSObject, GPGXPCProtocol {

    /// When non-nil, all GPG subprocesses run with `GNUPGHOME` set to this path
    /// instead of the user's default `~/.gnupg`. Intended for testing only.
    let gnupgHome: String?

    init(gnupgHome: String? = nil) {
        self.gnupgHome = gnupgHome
        super.init()
    }

    private static let defaults = UserDefaults(suiteName: "group.com.mahaupt.mailgpg")

    static func logNSError(_ error: NSError, prefix: StaticString) {
        log.error("\(prefix, privacy: .public) domain=\(error.domain, privacy: .public) code=\(error.code)")
    }

    func validatedKeyIdentifier(_ value: String, fieldName: String, allowShort: Bool = true) throws -> String {
        let allowedLengths: Set<Int> = allowShort ? [8, 16, 40, 64] : [40, 64]
        let isHex = value.unicodeScalars.allSatisfy { scalar in
            (48...57).contains(scalar.value)
                || (65...70).contains(scalar.value)
                || (97...102).contains(scalar.value)
        }
        guard allowedLengths.contains(value.count), isHex else {
            throw GPGXPCError.make(.encodingFailed, message: "Invalid \(fieldName)")
        }
        return value.uppercased()
    }

    /// Returns the current keyserver list from shared UserDefaults.
    /// The extension seeds the defaults on first launch, so this should never be empty.
    func currentKeyservers() -> [String] {
        Self.defaults?.stringArray(forKey: "keyservers") ?? []
    }

    // MARK: - Subprocess helper

    /// Runs the GPG binary with `args`, optionally piping `input` to stdin.
    /// Returns (stdout bytes, stderr string, exit code).
    ///
    /// Why separate stdout and stderr?
    /// - stdout carries the actual output (plaintext, signature, key listings).
    /// - stderr carries human-readable progress and error messages from GPG.
    /// - Machine-readable status output is captured separately by `gpgWithStatus`.
    func gpg(_ args: [String], input: Data? = nil) throws -> (stdout: Data, stderr: String, exitCode: Int32) {
        let path = try GPGLocator.locate()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        // --no-tty: never attempt to open or read from a TTY.
        // Without this a background process with no terminal can hang waiting
        // for input that will never come.
        process.arguments = ["--no-tty"] + args

        // Strip the Xcode dylib injection var so GPG doesn't choke on it.
        // Also clear GPG_TTY — we're a GUI app with no terminal; pinentry-mac
        // doesn't need it, and a stale value confuses pinentry-curses.
        var env = ProcessInfo.processInfo.environment
        env.removeValue(forKey: "DYLD_INSERT_LIBRARIES")
        env.removeValue(forKey: "GPG_TTY")
        if let home = gnupgHome { env["GNUPGHOME"] = home }
        process.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError  = errPipe

        if let input {
            let inPipe = Pipe()
            process.standardInput = inPipe
            try process.run()
            // Write stdin on a background thread to avoid deadlock: if the input
            // is larger than the pipe buffer (~64 KB), the write blocks until GPG
            // consumes some data. GPG in turn may block writing to stdout/stderr
            // once *their* pipe buffers fill. Reading stdout/stderr below on this
            // thread breaks the cycle.
            DispatchQueue.global(qos: .userInitiated).async {
                inPipe.fileHandleForWriting.write(input)
                inPipe.fileHandleForWriting.closeFile()   // signal EOF to GPG
            }
        } else {
            try process.run()
        }

        // Read stdout and stderr concurrently BEFORE waitUntilExit to prevent
        // deadlock. Both pipes have ~64 KB buffers; if either fills, GPG blocks.
        // Reading them sequentially can still deadlock when GPG writes to the
        // pipe we're not currently draining. Reading in parallel avoids this.
        var stdout  = Data()
        var errData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stdout = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.wait()
        process.waitUntilExit()
        return (stdout, String(data: errData, encoding: .utf8) ?? "", process.terminationStatus)
    }

    /// Runs GPG with machine-readable status output redirected to a private file.
    func gpgWithStatus(
        _ args: [String],
        input: Data? = nil
    ) throws -> (stdout: Data, stderr: String, status: String, exitCode: Int32) {
        let statusDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("mailgpg-status-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: statusDirectory,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: statusDirectory) }

        let statusURL = statusDirectory.appendingPathComponent("status")
        guard FileManager.default.createFile(
            atPath: statusURL.path,
            contents: Data(),
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw GPGXPCError.make(.gpgFailed, message: "Could not create private GPG status file")
        }

        let (stdout, stderr, exitCode) = try gpg(
            ["--status-file", statusURL.path] + args,
            input: input)
        let status = try String(contentsOf: statusURL, encoding: .utf8)
        return (stdout, stderr, status, exitCode)
    }

    // MARK: - RFC 2822 / MIME helpers — see GPGServiceImpl+MIME.swift
    // MARK: - Colon-format key parser + GPG status parsers — see GPGServiceImpl+Parsing.swift

    // MARK: - Error helpers

    /// Maps GPG sign/encrypt stderr to a user-readable message.
    /// Detects the "unusable secret key" case that occurs when a YubiKey or
    /// OpenPGP smartcard key stub can't be accessed via scdaemon.
    private func signError(code: Int32, stderr: String) -> String {
        log.error("signError: exit=\(code)")
        let lower = stderr.lowercased()
        if lower.contains("unusable") || lower.contains("unbrauchbar") {
            if lower.contains("public") || lower.contains("öffentlich") {
                return "Cannot encrypt: a recipient's public key is unusable (revoked or expired). " +
                       "(gpg: \(stderr.trimmingCharacters(in: .whitespacesAndNewlines)))"
            }
            return "Cannot sign: the secret key is not accessible. " +
                   "If your key is on a YubiKey or smartcard, make sure it is inserted. " +
                   "(gpg: \(stderr.trimmingCharacters(in: .whitespacesAndNewlines)))"
        }
        return "gpg sign failed (exit \(code)): \(stderr)"
    }

    // MARK: - Diagnostics

    func ping(reply: @escaping (String?, Error?) -> Void) {
        do {
            let path    = try GPGLocator.locate()
            let version = try GPGLocator.version(at: path)
            reply(version, nil)
        } catch {
            reply(nil, GPGXPCError.make(.gpgNotFound, message: error.localizedDescription))
        }
    }

    func getSystemStatus(reply: @escaping (Data?, Error?) -> Void) {
        // GPG binary
        let gpgPath    = try? GPGLocator.locate()
        let gpgVersion = gpgPath.flatMap { try? GPGLocator.version(at: $0) }

        // gpg-agent
        let agentRunning = (try? GPGAgent.ensureRunning()) ?? false

        // Pinentry
        let pinentry = GPGAgent.checkPinentry()
        let state: SystemStatus.PinentryState
        var configuredPath: String?
        var availablePath: String?
        switch pinentry {
        case .ok(let path):
            state = .ok
            configuredPath = path
        case .fixable(let path):
            state = .fixable
            availablePath = path
        case .nonMac(let configured, let fix):
            state = .nonMac
            configuredPath = configured
            availablePath = fix
        case .notInstalled:
            state = .notInstalled
        }

        let status = SystemStatus(
            gpgPath: gpgPath,
            gpgVersion: gpgVersion,
            agentRunning: agentRunning,
            pinentryState: state,
            pinentryConfiguredPath: configuredPath,
            pinentryAvailablePath: availablePath
        )
        do {
            reply(try xpcEncode(status), nil)
        } catch {
            reply(nil, error)
        }
    }

    func fixPinentry(reply: @escaping (Error?) -> Void) {
        guard let path = GPGAgent.availableMacPinentry else {
            reply(GPGXPCError.make(.gpgNotFound,
                message: "No pinentry-mac binary found. Install it via Homebrew: brew install pinentry-mac"))
            return
        }
        do {
            try GPGAgent.configurePinentry(path: path)
            reply(nil)
        } catch {
            reply(error)
        }
    }

    // MARK: - Outgoing

    func sign(data: Data, signerKeyID: String,
              reply: @escaping (Data?, Error?) -> Void) {
        log.info("sign: dataSize=\(data.count)")
        do {
            let signerKeyID = try validatedKeyIdentifier(signerKeyID, fieldName: "signer key ID")
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let cardCode = (try? gpg(["--card-status"]))?.exitCode ?? -1
            log.info("sign: card-status exit=\(cardCode)")
            let (rawHeaders, body) = splitMessage(data)

            // RFC 3156 §5: the detached signature must cover the complete first
            // MIME body part (Content-Type headers + blank line + body text),
            // not just the raw body text.
            let signedPart = buildSignedPart(rawHeaders: rawHeaders, body: body)
            // RFC 3156 requires signing the canonical CRLF form of the content.
            // Mail.app gives us LF internally, but SMTP transport will convert
            // LF→CRLF. Thunderbird verifies the CRLF bytes it receives, so we
            // must sign the CRLF version. The email is still built with LF (for
            // Mail.app compatibility) — SMTP transport restores the CRLF.
            let signedPartData = SignedMessage.canonical(signedPart)
            log.info("sign: signed part size=\(signedPartData.count) bytes (CRLF canonical), invoking gpg --detach-sign…")
            let (sigData, stderr, status, code) = try gpgWithStatus(
                ["--detach-sign", "--armor", "--batch", "--yes",
                 "--local-user", signerKeyID],
                input: signedPartData)
            if code == 0 {
                log.info("sign: succeeded, sig size=\(sigData.count) bytes")
                guard let micalg = signatureAlgorithm(status: status) else {
                    throw GPGXPCError.make(.gpgFailed, message: "GPG reported no supported signature hash.")
                }
                reply(buildSignedMessage(original: data, signedPart: signedPart,
                                         signature: sigData, micalg: micalg), nil)
            } else {
                let msg = signError(code: code, stderr: stderr)
                log.error("sign: gpg failed with exit=\(code)")
                throw GPGXPCError.make(.gpgFailed, message: msg)
            }
        } catch {
            Self.logNSError(error as NSError, prefix: "sign: error")
            reply(nil, error as NSError)
        }
    }

    private func recipientArguments(visible: [String], hidden: [String]) throws -> [String] {
        // A configured encrypt-to entry could otherwise expose a blind recipient.
        var args = hidden.isEmpty ? [String]() : ["--no-encrypt-to"]
        for (option, fingerprints) in [("--recipient", visible), ("--hidden-recipient", hidden)] {
            for fp in fingerprints {
                let id = try validatedKeyIdentifier(fp, fieldName: "recipient fingerprint", allowShort: false)
                args += [option, id]
            }
        }
        return args
    }

    func encrypt(data: Data, recipientFingerprints: [String], hiddenFingerprints: [String] = [],
                 reply: @escaping (Data?, Error?) -> Void) {
        do {
            let recipients = try recipientArguments(visible: recipientFingerprints, hidden: hiddenFingerprints)
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let (rawHeaders, body) = splitMessage(data)
            let innerMIME = buildInnerMIMEEntity(rawHeaders: rawHeaders, body: body)
            // --trust-model always: don't prompt about key trust during batch operations.
            var args = ["--encrypt", "--armor", "--batch", "--yes",
                        "--trust-model", "always"]
            args += recipients
            let (encData, stderr, code) = try gpg(args, input: innerMIME)
            guard code == 0 else {
                throw GPGXPCError.make(.gpgFailed,
                    message: "gpg encrypt failed (exit \(code)): \(stderr)")
            }
            reply(buildEncryptedMessage(original: data, encrypted: encData), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    func signAndEncrypt(data: Data, signerKeyID: String,
                        recipientFingerprints: [String], hiddenFingerprints: [String] = [],
                        reply: @escaping (Data?, Error?) -> Void) {
        do {
            let signerKeyID = try validatedKeyIdentifier(signerKeyID, fieldName: "signer key ID")
            let recipients = try recipientArguments(visible: recipientFingerprints, hidden: hiddenFingerprints)
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            log.info("signAndEncrypt: polling card-status…")
            let cardResult = try? gpg(["--card-status"])
            log.info("signAndEncrypt: card-status exit=\(cardResult?.exitCode ?? -1)")
            let (rawHeaders, body) = splitMessage(data)
            let innerMIME = buildInnerMIMEEntity(rawHeaders: rawHeaders, body: body)
            // --sign --encrypt in one pass: the signature is embedded inside
            // the encrypted envelope, so the recipient can verify after decrypting.
            var args = ["--sign", "--encrypt", "--armor", "--batch", "--yes",
                        "--trust-model", "always", "--local-user", signerKeyID]
            args += recipients
            log.info("signAndEncrypt: invoking gpg for \(recipientFingerprints.count + hiddenFingerprints.count) recipient(s)")
            let (encData, stderr, code) = try gpg(args, input: innerMIME)
            guard code == 0 else {
                throw GPGXPCError.make(.gpgFailed, message: signError(code: code, stderr: stderr))
            }
            reply(buildEncryptedMessage(original: data, encrypted: encData), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    // MARK: - Incoming

    // Override gpg.conf for passive Mail reads, including Spotlight indexing.
    // Keep the user's agent and other local settings available.
    static let localVerificationOptions = [
        "--no-auto-key-retrieve", "--no-auto-key-import",
        "--auto-key-locate", "clear,local", "--disable-dirmngr"
    ]


    func decrypt(data: Data,
                 reply: @escaping (Data?, Data?, Error?) -> Void) {
        do {
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            guard let content = IncomingPGP.encryptedContent(in: data) else {
                throw GPGXPCError.make(.incompleteMessage)
            }
            let payload = content.payload
            let (plaintext, _, statusText, code) = try gpgWithStatus(
                Self.localVerificationOptions + ["--decrypt", "--batch", "--yes"], input: payload)
            if let failure = decryptionFailure(status: statusText, exitCode: code) {
                throw GPGXPCError.make(failure, message: failure.decryptionAdvice)
            }
            let status = parseDecryptStatus(status: statusText)

            // MEDecodedMessage requires a complete RFC 2822 message (headers + body).
            // GPG only returns the decrypted payload bytes; we must reconstruct
            // the full message from the outer envelope headers.
            let reconstructed = reconstructDecryptedMessage(original: data, plaintext: plaintext, content: content)
            reply(reconstructed, try xpcEncode(enrichWithTrust(status)), nil)
        } catch {
            reply(nil, nil, error as NSError)
        }
    }

    func verify(data: Data, signature: Data,
                reply: @escaping (Data?, Error?) -> Void) {
        if gnupgHome == nil { _ = try? GPGAgent.ensureRunning() }
        // Keep only the detached signature on disk; stream the signed data via stdin.
        let tmp     = FileManager.default.temporaryDirectory
        let sigURL  = tmp.appendingPathComponent(UUID().uuidString + ".asc")
        defer {
            try? FileManager.default.removeItem(at: sigURL)
        }
        do {
            guard FileManager.default.createFile(
                atPath: sigURL.path,
                contents: signature,
                attributes: [.posixPermissions: 0o600]
            ) else {
                throw GPGXPCError.make(.gpgFailed, message: "Could not create temporary signature file")
            }

            let (_, stderr, statusText, code) = try gpgWithStatus(
                Self.localVerificationOptions + ["--verify", "--batch", sigURL.path, "-"],
                input: data)
            var parsedStatus = parseVerifyStatus(status: statusText)
            if code != 0, case .signed = parsedStatus {
                parsedStatus = .signatureInvalid(
                    reason: "gpg verification failed (exit \(code)): \(stderr)")
            }
            let status = enrichWithTrust(parsedStatus)
            reply(try xpcEncode(status), nil)
        } catch {
            reply(nil, GPGXPCError.make(.gpgFailed, message: error.localizedDescription))
        }
    }

    /// Called only from the explicit action in the signature details.
    func fetchAndVerify(data: Data, keyID: String, reply: @escaping (Data?, Error?) -> Void) {
        fetchAndVerify(data: data, keyID: keyID, fetch: { id in
            _ = try self.resolveKey(keyID: id)
        }, reply: reply)
    }

    func fetchAndVerify(data: Data, keyID: String, fetch: (String) throws -> Void,
                        reply: @escaping (Data?, Error?) -> Void) {
        do {
            let id = try validatedKeyIdentifier(keyID, fieldName: "signing key ID")
            guard id.count >= 16, let kind = IncomingPGP.classify(data) else {
                throw GPGXPCError.make(.encodingFailed)
            }
            // Importing a key proves nothing. Always check the original bytes again.
            switch kind {
            case .signed:
                guard let message = SignedMessage(data) else { throw GPGXPCError.make(.incompleteMessage) }
                try fetch(id)
                verify(data: message.verificationData, signature: message.signature, reply: reply)
            case .encrypted, .mixedInline:
                try fetch(id)
                decrypt(data: data) { _, status, error in reply(status, error) }
            }
        } catch {
            reply(nil, error as NSError)
        }
    }

    // MARK: - Key management — see GPGServiceImpl+KeyManagement.swift

}
