// GPGCryptoTests.swift
// MailGPGTests – integration tests for GPG sign/encrypt/decrypt/verify operations.
//
// Each test creates a fresh isolated GPG homedir (TempGPGHomedir) and a
// GPGServiceImpl pointed at it. No user keys are touched.

import XCTest
@testable import MailGPG

final class GPGCryptoTests: XCTestCase {

    var homedir: TempGPGHomedir!
    var svc: GPGServiceImpl!

    /// A minimal RFC 2822 message used as input to sign/encrypt operations.
    static let testMessage = Data(
        "From: mailgpg-test@example.com\nTo: mailgpg-test@example.com\nSubject: Test\nContent-Type: text/plain\n\nHello, MailGPG!"
            .utf8)

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
        svc = GPGServiceImpl(gnupgHome: homedir.path)
    }

    override func tearDownWithError() throws {
        homedir = nil
        svc = nil
        try super.tearDownWithError()
    }

    // MARK: - Encrypt / Decrypt

    func testEncryptDecryptRoundTrip() throws {
        let fp = homedir.fingerprint

        // Encrypt
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.encrypt(data: Self.testMessage, recipientFingerprints: [fp]) { data, error in
            XCTAssertNil(error, "Encrypt error: \(String(describing: error))")
            encrypted = data
            encSem.signal()
        }
        encSem.wait()

        let encData = try XCTUnwrap(encrypted, "No encrypted data returned")
        let encStr = String(data: encData, encoding: .utf8) ?? ""
        XCTAssertTrue(encStr.contains("multipart/encrypted"), "Output is not multipart/encrypted MIME")

        // Decrypt
        var plain: Data?
        var statusRaw: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: encData) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            decSem.signal()
        }
        decSem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssertTrue(plainStr.contains("Hello, MailGPG!"), "Decrypted body does not match original")

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) },
            "Could not decode SecurityStatus")
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted, got \(status)"); return
        }
        XCTAssertTrue(signers.isEmpty, "Encrypt-only message should have no signers")
    }

    func testGatewayRoundTripsWithIsolatedKey() throws {
        for inline in [true, false] {
            let secret = "Gateway test äöü"
            let input = inline ? secret : "Content-Type: text/plain; charset=utf-8\r\n\r\n" + secret
            var args = ["--batch", "--trust-model", "always", "--recipient", homedir.fingerprint]
            if inline { args.append("--armor") }
            let (ciphertext, _, code) = try homedir.run(args + ["--encrypt"], input: Data(input.utf8))
            XCTAssertEqual(code, 0)
            let base64 = ciphertext.base64EncodedString(options: .lineLength76Characters)
            let body = inline
                ? "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n\(base64)\n--B\nContent-Type: application/octet-stream; name=PGPexch.htm.pgp\n\nplaceholder"
                : "Content-Type: application/pgp-encrypted\n\nVersion: 1\n--B\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n\(base64)"
            let message = Data("From: \(homedir.email)\nContent-Type: multipart/mixed; boundary=B\n\n--B\n\(body)\n--B--".utf8)
            XCTAssertEqual(IncomingPGP.classify(message), .encrypted)
            var result: Data?
            svc.decrypt(data: message) { plaintext, _, error in
                XCTAssertNil(error)
                result = plaintext
            }
            let decoded = try XCTUnwrap(result)
            XCTAssertTrue(String(decoding: decoded, as: UTF8.self).contains(secret))
        }
    }

    func testMissingPrivateKeyDoesNotReturnPlaintext() throws {
        let other = try TempGPGHomedir()
        let (ciphertext, _, code) = try other.run(
            ["--batch", "--armor", "--encrypt", "--recipient", other.fingerprint],
            input: Data("Unrelated test key".utf8))
        XCTAssertEqual(code, 0)
        let message = Data("Content-Type: text/plain\n\n".utf8) + ciphertext
        var failure: GPGXPCError?
        svc.decrypt(data: message) { plaintext, _, error in
            XCTAssertNil(plaintext)
            failure = error.flatMap { GPGXPCError(nsError: $0) }
        }
        XCTAssertEqual(failure, .missingSecretKey)
    }

    func testDecryptInlinePGPPreservesSurroundingText() throws {
        let fp = homedir.fingerprint
        let secret = "Inline secret body"
        let (ciphertext, stderr, code) = try homedir.run(
            ["--armor", "--trust-model", "always", "--encrypt", "--recipient", fp],
            input: Data(secret.utf8)
        )
        XCTAssertEqual(code, 0, "Direct GPG encrypt failed: \(stderr)")

        let armor = String(data: ciphertext, encoding: .utf8)!
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let message = """
            From: sender@example.com
            To: \(homedir.email)
            Subject: Inline
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: 7bit

            Prefix before block

            \(armor)

            Suffix after block
            --BOUND
            Content-Type: text/html; charset=utf-8
            Content-Transfer-Encoding: 7bit

            <p>HTML untouched</p>
            --BOUND--
            """

        var plain: Data?
        var statusRaw: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: Data(message.utf8)) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            sem.signal()
        }
        sem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssert(plainStr.lowercased().contains("content-type: text/html; charset=utf-8"), "plain=\(plainStr)")
        XCTAssertFalse(plainStr.lowercased().contains("multipart/alternative"), "plain=\(plainStr)")
        let (_, bodyData) = svc.splitMessage(Data(plainStr.utf8))
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        XCTAssertEqual(IncomingPGP.classify(Data(message.utf8)), .mixedInline)
        XCTAssertFalse(body.contains("HTML untouched"))
        XCTAssertEqual(body.components(separatedBy: "Outside the PGP block").count, 3)
        XCTAssertTrue(body.contains("Decrypted PGP message"))
        XCTAssertTrue(body.contains("Prefix before block"), "body=\(body)")
        XCTAssertTrue(body.contains(secret), "body=\(body)")
        XCTAssertTrue(body.contains("Suffix after block"), "body=\(body)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "body=\(body)")

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) },
            "Could not decode SecurityStatus")
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted, got \(status)"); return
        }
        XCTAssertTrue(signers.isEmpty, "Encrypt-only message should have no signers")
    }

    // MARK: - Sign + verify round-trip

    func testSignRoundTrip() throws {
        let fp = homedir.fingerprint

        var signed: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.sign(data: Self.testMessage, signerKeyID: fp) { data, error in
            XCTAssertNil(error, "Sign error: \(String(describing: error))")
            signed = data
            sem.signal()
        }
        sem.wait()

        let signedStr = String(data: try XCTUnwrap(signed), encoding: .utf8) ?? ""
        XCTAssertTrue(signedStr.contains("multipart/signed"),           "Missing multipart/signed content type")
        XCTAssertTrue(signedStr.contains("application/pgp-signature"),  "Missing pgp-signature part")
        XCTAssertTrue(signedStr.contains("-----BEGIN PGP SIGNATURE-----"), "Missing PGP signature block")
        XCTAssertTrue(signedStr.contains("Hello, MailGPG!"),            "Signed body is missing")

        // Parse the multipart/signed MIME output and verify the signature is
        // cryptographically valid — catches bugs where sign() produces a correct
        // MIME structure but signs the wrong content or uses the wrong canonical form.
        let message = try XCTUnwrap(SignedMessage(try XCTUnwrap(signed)))
        XCTAssertEqual(message.displayData, Data("Content-Type: text/plain\n\nHello, MailGPG!".utf8))
        let signedContent = message.verificationData
        let sigData = message.signature

        var verifyStatus: SecurityStatus?
        let verifySem = DispatchSemaphore(value: 0)
        svc.verify(data: signedContent, signature: sigData) { statusData, error in
            XCTAssertNil(error, "Verify error: \(String(describing: error))")
            verifyStatus = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            verifySem.signal()
        }
        verifySem.wait()

        let vs = try XCTUnwrap(verifyStatus)
        guard case .signed(let signers) = vs else {
            XCTFail("Expected .signed after verify, got \(vs)"); return
        }
        XCTAssertEqual(signers[0].email, homedir.email)
    }

    func testSignedDisplayPreservesNestedAttachmentsAndLineEndings() throws {
        for eol in ["\n", "\r\n"] {
            let part = [
                "Content-Type: multipart/mixed; boundary=outer-inner", "",
                "--outer-inner", "Content-Type: text/plain", "", "Grüße --outer",
                "--outer-inner", "Content-Type: text/plain; name=notes.txt",
                "Content-Disposition: attachment; filename=notes.txt", "", "Keep this",
                "--outer-inner--", ""
            ].joined(separator: eol)
            let raw = [
                "Subject: boundary=wrong", "Content-Type: multipart/signed;",
                " protocol=\"application/pgp-signature\"; boundary=outer", "",
                "--outer", part, "--outer", "Content-Type: application/pgp-signature",
                "", "signature", "--outer--"
            ].joined(separator: eol)
            let parsed = try XCTUnwrap(SignedMessage(Data(raw.utf8)))
            XCTAssertEqual(parsed.displayData, Data(part.utf8))
            XCTAssertEqual(parsed.signature, Data("signature".utf8))
            XCTAssertEqual(parsed.verificationData, Data(part.replacingOccurrences(
                of: eol, with: "\r\n").utf8))
            XCTAssertNil(SignedMessage(Data(raw.dropLast(9).utf8)))
        }
    }

    func testSignedLatin1RoundTrip() throws {
        let entity = Data("Content-Type: text/plain; charset=iso-8859-1\n\n".utf8) + Data([0xe4, 0xff])
        var wire: Data?
        svc.sign(data: entity, signerKeyID: homedir.fingerprint) { wire = $0; XCTAssertNil($1) }
        let message = try XCTUnwrap(SignedMessage(try XCTUnwrap(wire)))
        XCTAssertEqual(message.displayData, entity)
        var verified: Data?
        svc.verify(data: message.verificationData, signature: message.signature) {
            verified = $0
            XCTAssertNil($1)
        }
        let status = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(verified))
        guard case .signed = status else { return XCTFail("Signature failed") }
    }

    // MARK: - Verify (detached signature)

    func testVerifyGoodSignature() throws {
        let plainData = "Hello, MailGPG!".data(using: .utf8)!
        let fp = homedir.fingerprint

        // Sign directly using the test homedir's GPG binary
        let (sigData, signErr, signCode) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--yes", "--local-user", fp],
            input: plainData)
        XCTAssertEqual(signCode, 0, "Direct GPG sign failed: \(signErr)")

        // Verify via GPGServiceImpl
        var status: SecurityStatus?
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: plainData, signature: sigData) { statusData, error in
            XCTAssertNil(error, "Verify error: \(String(describing: error))")
            status = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            sem.signal()
        }
        sem.wait()

        let s = try XCTUnwrap(status)
        guard case .signed(let signers) = s else {
            XCTFail("Expected .signed, got \(s)"); return
        }
        XCTAssertEqual(signers.count, 1)
        // GPG2 reports the SIGNING-SUBKEY fingerprint in VALIDSIG, not the primary key.
        // Confirm the signer belongs to our test key via email, and that enrichWithTrust
        // could look it up (trustLevel != .unknown means the key was found in the homedir).
        XCTAssertEqual(signers[0].email, homedir.email)
        XCTAssertFalse(signers[0].fingerprint.isEmpty)
    }

    func testVerifyBadSignature() throws {
        let originalData = "Hello!".data(using: .utf8)!
        let tamperedData = "Goodbye!".data(using: .utf8)!
        let fp = homedir.fingerprint

        // Sign the original data
        let (sigData, _, signCode) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--yes", "--local-user", fp],
            input: originalData)
        XCTAssertEqual(signCode, 0)

        // Verify the signature against different (tampered) data
        var status: SecurityStatus?
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: tamperedData, signature: sigData) { statusData, _ in
            status = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            sem.signal()
        }
        sem.wait()

        let s = try XCTUnwrap(status)
        if case .signatureInvalid = s { /* expected */ }
        else { XCTFail("Expected .signatureInvalid for tampered data, got \(s)") }
    }

    // MARK: - Sign + Encrypt / Decrypt

    func testSignEncryptDecryptRoundTrip() throws {
        let fp = homedir.fingerprint

        // Sign + encrypt in one pass
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.signAndEncrypt(
            data: Self.testMessage,
            signerKeyID: fp,
            recipientFingerprints: [fp]) { data, error in
                XCTAssertNil(error, "SignAndEncrypt error: \(String(describing: error))")
                encrypted = data
                encSem.signal()
        }
        encSem.wait()

        // Decrypt — signature info should survive inside the encrypted payload
        var plain: Data?
        var statusRaw: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: try XCTUnwrap(encrypted)) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            decSem.signal()
        }
        decSem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssertTrue(plainStr.contains("Hello, MailGPG!"))

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) })
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted(signers:), got \(status)"); return
        }
        XCTAssertEqual(signers.count, 1, "Expected exactly one signer")
        // GPG2 reports the signing-subkey fingerprint in VALIDSIG, not the primary key.
        // Verify signer identity via email; fingerprint non-empty confirms it was parsed.
        XCTAssertEqual(signers[0].email, homedir.email)
        XCTAssertFalse(signers[0].fingerprint.isEmpty)
    }

    func testVerifySigningSubkeyWithSecondaryUID() throws {
        let fp = homedir.fingerprint
        let alias = "alias@example.org"
        let uid = "Alias <\(alias)>"
        func update(_ arguments: [String]) throws {
            let (_, error, code) = try homedir.run(["--batch", "--pinentry-mode", "loopback",
                                                    "--passphrase", ""] + arguments)
            XCTAssertEqual(code, 0, error)
        }
        try update(["--quick-add-uid", fp, uid])
        try update(["--quick-set-primary-uid", fp, "MailGPG Test <\(homedir.email)>"])
        try update(["--quick-add-key", fp, "ed25519", "sign", "1d"])
        let (listing, _, _) = try homedir.run(["--with-colons", "--with-subkey-fingerprint",
                                              "--list-keys", fp])
        let fingerprints = String(decoding: listing, as: UTF8.self).split(separator: "\n")
            .filter { $0.hasPrefix("fpr:") }.compactMap { $0.split(separator: ":").last }
        let subkey = String(try XCTUnwrap(fingerprints.last))
        XCTAssertNotEqual(subkey, fp)
        let data = Data("From: \(alias)\n\nTest".utf8)
        let (signature, error, code) = try homedir.run(
            ["--batch", "--local-user", subkey + "!", "--detach-sign"], input: data)
        XCTAssertEqual(code, 0, error)

        func verify() throws -> SecurityStatus {
            var result: Data?
            svc.verify(data: data, signature: signature) { value, error in
                XCTAssertNil(error)
                result = value
            }
            return try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result))
        }
        let status = try verify()
        guard case .signed(let raw) = status,
              case .signed(let matched) = status.checkingSenderIdentity(from: alias)
        else { return XCTFail("Signing subkey did not authenticate the alias") }
        XCTAssertEqual(raw.first?.email, homedir.email)
        XCTAssertEqual(matched.first?.fingerprint, subkey)
        XCTAssertEqual(matched.first?.email, alias)
        try update(["--quick-revoke-uid", fp, uid])
        guard case .signatureInvalid = try verify().checkingSenderIdentity(from: alias)
        else { return XCTFail("Revoked alias was accepted") }
    }
}

extension GPGCryptoTests {
    func testMissingDetachedKeyStaysLocalUntilExplicitRetry() throws {
        try checkMissingKey(encrypted: false)
    }

    func testMissingEmbeddedKeyStaysLocalUntilExplicitRetry() throws {
        try checkMissingKey(encrypted: true)
    }

    private func checkMissingKey(encrypted: Bool) throws {
        let sender = try TempGPGHomedir()
        let signingService = GPGServiceImpl(gnupgHome: sender.path)
        var wire: Data?
        if encrypted {
            let recipient = try homedir.run(["--export", homedir.fingerprint]).0
            XCTAssertEqual(try sender.run(["--batch", "--import"], input: recipient).2, 0)
            signingService.signAndEncrypt(data: Self.testMessage, signerKeyID: sender.fingerprint,
                                          recipientFingerprints: [homedir.fingerprint]) {
                wire = $0
                XCTAssertNil($1)
            }
        } else {
            signingService.sign(data: Self.testMessage, signerKeyID: sender.fingerprint) {
                wire = $0
                XCTAssertNil($1)
            }
        }
        let original = try XCTUnwrap(wire)

        // Trap any attempted keyserver access before dirmngr can start.
        let trap = homedir.path + "/fake-dirmngr"
        let marker = homedir.path + "/lookup"
        try "#!/bin/sh\ntouch \(marker)\nexit 1\n".write(toFile: trap, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: trap)
        let config = """
        auto-key-retrieve
        auto-key-import
        auto-key-locate clear,keyserver
        keyserver hkp://127.0.0.1:1
        dirmngr-program \(trap)

        """
        try config.write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
        var json: Data?
        if encrypted {
            svc.decrypt(data: original) { plaintext, status, error in
                XCTAssertNil(error)
                XCTAssertTrue(String(decoding: plaintext ?? Data(), as: UTF8.self).contains("Hello, MailGPG!"))
                json = status
            }
        } else {
            let message = try XCTUnwrap(SignedMessage(original))
            svc.verify(data: message.verificationData, signature: message.signature) {
                json = $0
                XCTAssertNil($1)
            }
        }
        let missing = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(json))
        guard case .keyNotFound(let id) = missing else { return XCTFail("Expected missing key") }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))

        func retry(_ bytes: Data, fetch: (String) throws -> Void) throws -> SecurityStatus {
            var result: Data?
            svc.fetchAndVerify(data: bytes, keyID: id, fetch: fetch) {
                result = $0
                XCTAssertNil($1)
            }
            return try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result))
        }
        XCTAssertEqual(try retry(original) { _ in }, missing)
        let status = try retry(original) { requested in
            XCTAssertEqual(requested, id)
            let key = try sender.run(["--export", sender.fingerprint]).0
            XCTAssertEqual(try self.homedir.run(["--batch", "--import"], input: key).2, 0)
        }
        switch (encrypted, status.checkingSenderIdentity(from: sender.email)) {
        case (true, .encrypted(let signers)), (false, .signed(let signers)):
            XCTAssertEqual(signers.map(\.keyID), [id])
        default: XCTFail("Signature was not verified after import")
        }
        if !encrypted {
            let changed = String(decoding: original, as: UTF8.self)
                .replacingOccurrences(of: "Hello,", with: "Changed,")
            guard case .signatureInvalid = try retry(Data(changed.utf8), fetch: { _ in }) else {
                return XCTFail("Import must not bypass verification")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))

        // Positive control: an explicit lookup must actually trigger the trap.
        _ = try homedir.run(["--batch", "--recv-keys", id])
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker))
    }

    func testInvalidLookupDoesNotFetch() {
        for id in ["unknown", "DEADBEEF", "--help"] {
            svc.fetchAndVerify(data: Self.testMessage, keyID: id, fetch: { _ in XCTFail("Unexpected lookup") }) {
                XCTAssertNil($0)
                XCTAssertNotNil($1)
            }
        }
    }
}

extension GPGCryptoTests {
    func testSharedRecipientKeyIsVisibleOnlyWhenNeeded() {
        let keys = ["to": "aa", "cc": "bb", "alias": "AA", "self": "cc", "blind": "dd", "other": "DD"]
        let mixed = EncryptionRecipients(keys: keys, visibleAddresses: ["to", "cc"], sender: "CC")
        XCTAssertEqual(mixed.visible, ["AA", "BB", "CC"])
        XCTAssertEqual(mixed.hidden, ["DD"])
        let blind = EncryptionRecipients(keys: keys, visibleAddresses: [], sender: "CC")
        XCTAssertEqual(blind.visible, ["CC"])
        XCTAssertEqual(blind.hidden, ["AA", "BB", "DD"])
    }

    func testBlindRecipientPacketsAndDelivery() throws {
        let to = try TempGPGHomedir()
        let bcc = try TempGPGHomedir()
        for recipient in [to, bcc] {
            let key = try recipient.run(["--export", recipient.fingerprint]).0
            XCTAssertEqual(try homedir.run(["--batch", "--import"], input: key).2, 0)
            let senderKey = try homedir.run(["--export", homedir.fingerprint]).0
            XCTAssertEqual(try recipient.run(["--batch", "--import"], input: senderKey).2, 0)
        }
        let visible = [homedir.fingerprint, to.fingerprint]
        let original = Data("Bcc: blind@example.test,\n hidden@example.test\n".utf8) + Self.testMessage
        for sign in [false, true] {
            var output: Data?
            let receive: (Data?, Error?) -> Void = { output = $0; XCTAssertNil($1) }
            if sign {
                svc.signAndEncrypt(data: original, signerKeyID: homedir.fingerprint,
                                   recipientFingerprints: visible, hiddenFingerprints: [bcc.fingerprint],
                                   reply: receive)
            } else {
                svc.encrypt(data: original, recipientFingerprints: visible,
                            hiddenFingerprints: [bcc.fingerprint], reply: receive)
            }
            let wire = try XCTUnwrap(output)
            // The returned data is Mail's routing input, before SMTP transmission.
            XCTAssertTrue(wire.starts(with: Data("Bcc: blind@example.test,\n hidden@example.test\n".utf8)))
            let payload = try XCTUnwrap(IncomingPGP.encryptedContent(in: wire)).payload
            let (_, status, _) = try svc.gpg(["--batch", "--status-fd", "2", "--list-only", "--decrypt"],
                                             input: payload)
            let ids = status.components(separatedBy: "\n").filter { $0.hasPrefix("[GNUPG:] ENC_TO ") }
                .map { String($0.split(separator: " ")[2]) }
            XCTAssertEqual(ids.count, 3)
            XCTAssertEqual(ids.filter { $0 == "0000000000000000" }.count, 1)
            for recipient in [homedir!, to, bcc] {
                let (plain, result, code) = try recipient.run(["--batch", "--status-fd", "2", "--decrypt"],
                                                              input: payload)
                XCTAssertEqual(code, 0)
                XCTAssertTrue(String(decoding: plain, as: UTF8.self).contains("Hello, MailGPG!"))
                XCTAssertEqual(result.contains("[GNUPG:] VALIDSIG "), sign)
                if recipient === bcc {
                    let keys = try recipient.run(["--with-colons", "--list-secret-keys"]).0
                    for line in String(decoding: keys, as: UTF8.self).split(separator: "\n")
                        where line.hasPrefix("sec:") || line.hasPrefix("ssb:") {
                        XCTAssertFalse(ids.contains(String(line.components(separatedBy: ":")[4])))
                    }
                }
            }
        }
    }

    func testMicalgMatchesActualSignature() throws {
        for (hash, id) in [("SHA256", "8"), ("SHA512", "10")] {
            try "digest-algo \(hash)\n".write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
            var output: Data?
            svc.sign(data: Self.testMessage, signerKeyID: homedir.fingerprint) { output = $0; XCTAssertNil($1) }
            let wire = try XCTUnwrap(output)
            XCTAssertTrue(String(decoding: wire, as: UTF8.self).contains("micalg=\"pgp-\(hash.lowercased())\""))
            let message = try XCTUnwrap(SignedMessage(wire))
            let path = homedir.path + "/test.asc"
            try message.signature.write(to: URL(fileURLWithPath: path))
            let (_, status, code) = try homedir.run(["--batch", "--status-fd", "2", "--verify", path, "-"],
                                                     input: message.verificationData)
            XCTAssertEqual(code, 0)
            let valid = try XCTUnwrap(status.components(separatedBy: "\n").first { $0.hasPrefix("[GNUPG:] VALIDSIG ") })
            XCTAssertEqual(String(valid.split(separator: " ")[9]), id)
        }
    }

    func testMicalgRejectsMissingAmbiguousAndUnsupportedStatus() {
        let record = "[GNUPG:] SIG_CREATED D 1 9 00 1 ABC"
        XCTAssertEqual(svc.signatureAlgorithm(status: record), "pgp-sha384")
        XCTAssertNil(svc.signatureAlgorithm(status: "gpg: SIG_CREATED D 1 8 00 1 ABC"))
        XCTAssertNil(svc.signatureAlgorithm(status: record + "\n" + record))
        XCTAssertNil(svc.signatureAlgorithm(status: "[GNUPG:] SIG_CREATED D 1 99 00 1 ABC"))
    }
}

extension GPGCryptoTests {
    func testDecryptionLimitRejectsEntireMessageAndAllowsNextMessage() throws {
        let service = GPGServiceImpl(gnupgHome: homedir.path, maxDecryptedBytes: 1024)
        func encrypt(_ message: Data) throws -> Data {
            var encrypted: Data?
            service.encrypt(data: message, recipientFingerprints: [homedir.fingerprint]) { data, error in
                XCTAssertNil(error)
                encrypted = data
            }
            return try XCTUnwrap(encrypted)
        }
        let large = try encrypt(Self.testMessage + Data(repeating: 65, count: 200000))
        var failure: Error?
        service.decrypt(data: large) { data, status, error in
            XCTAssertNil(data)
            XCTAssertNil(status)
            failure = error
        }
        XCTAssertEqual(GPGXPCError(nsError: try XCTUnwrap(failure)), .outputTooLarge)
        let small = try encrypt(Self.testMessage)
        var plaintext: Data?
        service.decrypt(data: small) { data, status, error in
            XCTAssertNil(error)
            XCTAssertNotNil(status)
            plaintext = data
        }
        XCTAssertTrue(String(decoding: try XCTUnwrap(plaintext), as: UTF8.self).contains("Hello, MailGPG!"))
    }
}

extension GPGCryptoTests {
    func testIndependentSigningAndSentCopyKeys() throws {
        let address = "split@example.org"
        for usage in ["sign", "encr"] {
            let (_, stderr, code) = try homedir.run([
                "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-generate-key", "Test \(usage) <\(address)>", "rsa2048", usage, "1d"
            ])
            XCTAssertEqual(code, 0, stderr)
        }
        var listing: Data?
        svc.listSecretKeys { data, error in
            XCTAssertNil(error)
            listing = data
        }
        let keys = try xpcDecode([KeyInfo].self, from: XCTUnwrap(listing))
        let signer = try XCTUnwrap(KeyInfo.selectSenderKey(
            for: .signing, from: keys, senderEmail: address, defaultFingerprint: nil))
        let own = try XCTUnwrap(KeyInfo.selectSenderKey(
            for: .sentCopy, from: keys, senderEmail: address, defaultFingerprint: nil))
        XCTAssertNotEqual(signer.fingerprint, own.fingerprint)
        XCTAssertNil(KeyInfo.selectSenderKey(for: .sentCopy, from: keys, senderEmail: address,
                                            defaultFingerprint: nil, overrides: [address: signer.fingerprint]))
        XCTAssertNil(KeyInfo.selectSenderKey(for: .signing, from: keys, senderEmail: address,
                                            defaultFingerprint: nil, overrides: [address: own.fingerprint]))
        XCTAssertEqual(try svc.resolveKey(email: address)?.fingerprint, own.fingerprint)
        let message = Data("From: \(address)\nTo: \(address)\nContent-Type: text/plain\n\nSplit test".utf8)
        var encrypted: Data?
        svc.signAndEncrypt(data: message, signerKeyID: signer.fingerprint,
                           recipientFingerprints: [own.fingerprint]) { data, error in
            XCTAssertNil(error)
            encrypted = data
        }
        var status: Data?
        svc.decrypt(data: try XCTUnwrap(encrypted)) { plain, result, error in
            XCTAssertNil(error)
            XCTAssertTrue(String(decoding: plain ?? Data(), as: UTF8.self).contains("Split test"))
            status = result
        }
        guard case .encrypted(let signers) = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(status)) else {
            return XCTFail("Expected an encrypted message")
        }
        XCTAssertEqual(signers.first?.fingerprint, signer.fingerprint)
    }
}
