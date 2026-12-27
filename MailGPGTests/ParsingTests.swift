// ParsingTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class ParsingTests: XCTestCase {

    let svc = GPGServiceImpl()

    // MARK: - parseUID

    func testParseUID_fullFormat() {
        let (name, email) = svc.parseUID("Alice Wonderland (work key) <alice@example.com>")
        XCTAssertEqual(name,  "Alice Wonderland")
        XCTAssertEqual(email, "alice@example.com")
    }

    func testParseUID_noComment() {
        let (name, email) = svc.parseUID("Bob Builder <bob@example.com>")
        XCTAssertEqual(name,  "Bob Builder")
        XCTAssertEqual(email, "bob@example.com")
    }

    func testParseUID_noEmail() {
        let (name, email) = svc.parseUID("Carol Without Email")
        XCTAssertEqual(name,  "Carol Without Email")
        XCTAssertEqual(email, "")
    }

    func testParseUID_emailOnly() {
        let (_, email) = svc.parseUID("<dave@example.com>")
        XCTAssertEqual(email, "dave@example.com")
    }

    func testParseUID_empty() {
        let (name, email) = svc.parseUID("")
        XCTAssertEqual(name,  "")
        XCTAssertEqual(email, "")
    }

    func testParseUID_usesLastAngleBrackets() {
        // Multiple angle bracket pairs → last pair wins
        let (_, email) = svc.parseUID("Name <old@example.com> <real@example.com>")
        XCTAssertEqual(email, "real@example.com")
    }

    // MARK: - parseColonOutput: public keys

    // GPG colon format: type:validity:keylen:algo:keyid:created:expires:hash:ownertrust:uid_or_fpr...
    //                    [0]    [1]      [2]   [3]   [4]    [5]     [6]   [7]    [8]       [9]

    func testParseColonOutput_publicKey() {
        // validity(f=full), ownertrust(u=ultimate), no expiry
        let output = """
            pub:f:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:f::::1600000001::UID_HASH::Alice Wonderland <alice@example.com>:::::::::0:
            sub:f:4096:1:DEADBEEFDEADBEEF:1600000000::::::e:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        let k = keys[0]
        XCTAssertEqual(k.fingerprint,  "AABBCCDD112233441122334411223344AABBCCDD")
        XCTAssertEqual(k.keyID,        "AABBCCDD")    // last 8 chars of fingerprint
        XCTAssertEqual(k.name,         "Alice Wonderland")
        XCTAssertEqual(k.email,        "alice@example.com")
        XCTAssertEqual(k.trustLevel,   .ultimate)     // ownertrust field = 'u'
        XCTAssertEqual(k.validity,     .full)          // validity field   = 'f'
        XCTAssertFalse(k.hasSecretKey)
        XCTAssertFalse(k.isRevoked)
        XCTAssertNil(k.expiresAt)
    }

    func testParseColonOutput_secretKey() {
        let output = """
            sec:u:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:u::::1600000001::UID_HASH::Bob Builder <bob@example.com>:::::::::0:
            ssb:u:4096:1:DEADBEEFDEADBEEF:1600000000::::::e:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: true)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].name,  "Bob Builder")
        XCTAssertEqual(keys[0].email, "bob@example.com")
        XCTAssertTrue(keys[0].hasSecretKey)
    }

    func testParseColonOutput_secretKeyStub() {
        // A stub still belongs in the list, even if the primary secret key is missing.
        let output = """
            sec#:u:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:u::::1600000001::UID_HASH::Carol Yubikey <carol@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: true)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].email, "carol@example.com")
    }

    func testParseColonOutput_revokedKey() {
        let output = """
            pub:r:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:r::::1600000001::UID_HASH::Dave Revoked <dave@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        XCTAssertTrue(keys[0].isRevoked)
    }

    func testParseColonOutput_withExpiry() {
        let expiry: Double = 1893456000
        let output = """
            pub:f:4096:1:AABBCCDD11223344:1600000000:\(Int(expiry))::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:f::::1600000001::UID_HASH::Eve Expires <eve@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        XCTAssertNotNil(keys[0].expiresAt)
        XCTAssertEqual(keys[0].expiresAt!.timeIntervalSince1970, expiry, accuracy: 1.0)
    }

    func testParseColonOutput_ownertrust_n_mapsToNone() {
        // GPG uses 'n' for "not trusted" in the ownertrust field, but 'n' is not a
        // TrustLevel raw value — it must be explicitly mapped to .none.
        let output = """
            pub:f:4096:1:AABBCCDD11223344:1600000000:::n:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:f::::1600000001::UID_HASH::Frank <frank@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].trustLevel, .none)
    }

    func testParseColonOutput_validity_n_mapsToNone() {
        // Same mapping but for the validity field
        let output = """
            pub:n:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:n::::1600000001::UID_HASH::Grace <grace@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].validity, .none)
    }

    func testParseColonOutput_multipleUIDs() {
        // Multiple UIDs per key — primary email plus all secondary active emails should be preserved
        let output = """
            pub:f:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:f::::1600000001::UID_HASH::Primary Name <primary@example.com>:::::::::0:
            uid:f::::1600000002::UID_HASH::Secondary Name <secondary@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].email, "primary@example.com")
        XCTAssertEqual(keys[0].emails, ["primary@example.com", "secondary@example.com"])
        XCTAssertTrue(keys[0].matches(email: "SECONDARY@EXAMPLE.COM"))
    }

    func testParseColonOutput_skipsRevokedAndDuplicateUIDs() {
        let output = """
            sec:u:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:r::::1600000000::H1::Alice Revoked <old@example.com>:::::::::0:
            uid:u::::1600000001::H2::Alice <primary@example.com>:::::::::0:
            uid:u::::1600000002::H3::Alice Alt <Secondary@example.com>:::::::::0:
            uid:u::::1600000003::H4::Alice Dup <secondary@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: true)
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].email, "primary@example.com")
        XCTAssertEqual(keys[0].emails, ["primary@example.com", "Secondary@example.com"])
        XCTAssertFalse(keys[0].matches(email: "old@example.com"))
    }

    func testParseColonOutput_multipleKeysWithMultipleUIDs() {
        let output = """
            sec#:u:3072:1:1111111122222222:1620000000:::u:
            fpr:::::::::1111111111111111111111111111111122222222:
            uid:u::::1620000001::H1::Old Key <user@gmail.com>:::::::::0:
            uid:u::::1620000002::H2::Old Key <user@example.cn>:::::::::0:
            ssb#:u:3072:1:3333333344444444:1620000000::::::e:
            sec#:u:4096:1:AAAABBBBCCCCDDDD:1796000000:::u:
            fpr:::::::::AAAABBBBCCCCDDDD111122223333AAAABBBBCCCCDDDD:
            uid:u::::1796000001::H3::New Key <user@example.cn>:::::::::0:
            uid:u::::1796000002::H4::New Key <user@gmail.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: true)
        XCTAssertEqual(keys.count, 2)
        XCTAssertEqual(keys[0].emails, ["user@gmail.com", "user@example.cn"])
        XCTAssertEqual(keys[1].emails, ["user@example.cn", "user@gmail.com"])
        XCTAssertTrue(keys[1].matches(email: "user@gmail.com"))
    }

    func testKeyInfo_decodesLegacyJSONWithoutEmailsField() throws {
        let legacyJSON = """
            {
              "fingerprint": "AABBCCDD112233441122334411223344AABBCCDD",
              "keyID": "AABBCCDD",
              "email": "alice@example.com",
              "name": "Alice",
              "trustLevel": "u",
              "validity": "u",
              "hasSecretKey": true,
              "isRevoked": false
            }
            """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(KeyInfo.self, from: legacyJSON)
        XCTAssertEqual(decoded.email, "alice@example.com")
        XCTAssertEqual(decoded.emails, ["alice@example.com"])
        XCTAssertTrue(decoded.matches(email: "alice@example.com"))
    }

    func testSelectSigningKey_prefersDefaultKeyWhenMultipleKeysShareEmail() {
        let oldKey = KeyInfo(
            fingerprint: "1111111111111111111111111111111122222222",
            keyID: "22222222",
            email: "user@gmail.com",
            emails: ["user@gmail.com", "user@example.cn"],
            name: "Old Key",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        let newKey = KeyInfo(
            fingerprint: "AAAABBBBCCCCDDDD111122223333AAAABBBBCCCC",
            keyID: "AAAABBBB",
            email: "user@example.cn",
            emails: ["user@example.cn", "user@gmail.com"],
            name: "New Key",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))

        let keys = [oldKey, newKey]
        XCTAssertNil(KeyInfo.selectSenderKey(for: .signing, from: keys, senderEmail: "user@gmail.com", defaultFingerprint: nil))
        let overrides = ["user@gmail.com": oldKey.fingerprint.lowercased()]
        XCTAssertEqual(KeyInfo.selectSenderKey(for: .signing, from: keys, senderEmail: " USER@GMAIL.COM ",
            defaultFingerprint: newKey.fingerprint, overrides: overrides), oldKey)
        XCTAssertNil(KeyInfo.selectSenderKey(for: .signing, from: [newKey], senderEmail: "user@gmail.com",
            defaultFingerprint: newKey.fingerprint, overrides: overrides))

        let selectedForGmail = KeyInfo.selectSenderKey(for: .signing,
            from: [oldKey, newKey],
            senderEmail: "user@gmail.com",
            defaultFingerprint: newKey.fingerprint)
        XCTAssertEqual(selectedForGmail?.fingerprint, newKey.fingerprint)

        let selectedForDomain = KeyInfo.selectSenderKey(for: .signing,
            from: [oldKey, newKey],
            senderEmail: "user@example.cn",
            defaultFingerprint: newKey.fingerprint, overrides: overrides)
        XCTAssertEqual(selectedForDomain?.fingerprint, newKey.fingerprint)
    }

    func testTrustedKeyStillNeedsExplicitReplacementForMatchingAlias() {
        let key = KeyInfo(
            fingerprint: "ABC", keyID: "ABC", email: "alice@example.com",
            emails: ["alice@example.com", "alias@example.com"], name: "Alice",
            trustLevel: .ultimate, validity: .full, hasSecretKey: false,
            expiresAt: nil, isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        XCTAssertTrue(key.trusted)
        XCTAssertTrue(key.canEncryptTo("ALIAS@example.com"))
        XCTAssertFalse(key.canEncryptTo("other@example.com"))
        let pins = RecipientPins(values: ["alias@example.com": "DEF"])
        XCTAssertThrowsError(try pins.validate(["alias@example.com": key.fingerprint]))
    }

    func testPinChecksAreReadOnlyUntilEncryptionSucceeds() throws {
        var pins = RecipientPins(values: [:])
        let recipients = ["alice@example.com": "abc"]
        try pins.validate(recipients)
        XCTAssertTrue(pins.values.isEmpty)
        try pins.recordSuccessfulEncryption(recipients)
        XCTAssertEqual(pins.values["alice@example.com"], "ABC")
        XCTAssertNoThrow(try pins.validate(recipients))
        XCTAssertThrowsError(try pins.validate(["alice@example.com": "DEF"]))
    }

    func testConcurrentFirstUseRejectsEntireStaleResult() throws {
        var pins = RecipientPins(values: [:])
        let pending = ["alice@example.com": "A", "bob@example.com": "B"]
        try pins.validate(pending)
        try pins.recordSuccessfulEncryption(["alice@example.com": "C"])
        XCTAssertThrowsError(try pins.recordSuccessfulEncryption(pending))
        XCTAssertEqual(pins.values, ["alice@example.com": "C"])
    }

    func testReplacementIsAddressSpecificAndInvalidatesStaleWindows() throws {
        let original = ["alice@example.com": "A", "alias@example.com": "A"]
        var pins = RecipientPins(values: original)
        try pins.replace(for: "alice@example.com", expected: "A", with: "B")
        XCTAssertEqual(pins.values["alias@example.com"], "A")
        XCTAssertThrowsError(try pins.validate(original))
        XCTAssertThrowsError(try pins.recordSuccessfulEncryption(original))
        XCTAssertThrowsError(try pins.replace(for: "alice@example.com", expected: "A", with: "C"))
        XCTAssertEqual(pins.values["alice@example.com"], "B")
    }

    func testSelectSigningKey_matchesSecondaryUIDWithoutDefault() {
        let keyA = KeyInfo(
            fingerprint: "1111111111111111111111111111111111111111",
            keyID: "11111111",
            email: "other@example.com",
            name: "Other",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        let keyB = KeyInfo(
            fingerprint: "2222222222222222222222222222222222222222",
            keyID: "22222222",
            email: "primary@example.cn",
            emails: ["primary@example.cn", "alias@gmail.com"],
            name: "Multi",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))

        let selected = KeyInfo.selectSenderKey(for: .signing,
            from: [keyA, keyB],
            senderEmail: "alias@gmail.com",
            defaultFingerprint: nil)
        XCTAssertEqual(selected?.fingerprint, keyB.fingerprint)
    }

    func testSelectSigningKey_prefersSenderMatchOverNonMatchingDefault() {
        let workKey = KeyInfo(
            fingerprint: "1111111111111111111111111111111111111111",
            keyID: "11111111",
            email: "work@company.com",
            name: "Work",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        let personalKey = KeyInfo(
            fingerprint: "2222222222222222222222222222222222222222",
            keyID: "22222222",
            email: "personal@gmail.com",
            name: "Personal",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))

        let selected = KeyInfo.selectSenderKey(for: .signing,
            from: [personalKey, workKey],
            senderEmail: "work@company.com",
            defaultFingerprint: personalKey.fingerprint)
        XCTAssertEqual(selected?.fingerprint, workKey.fingerprint)
    }

    func testSelectSigningKey_rejectsUnrelatedDefault() {
        let keyA = KeyInfo(
            fingerprint: "1111111111111111111111111111111111111111",
            keyID: "11111111",
            email: "a@example.com",
            name: "A",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        let keyB = KeyInfo(
            fingerprint: "2222222222222222222222222222222222222222",
            keyID: "22222222",
            email: "b@example.com",
            name: "B",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))

        let selected = KeyInfo.selectSenderKey(for: .signing,
            from: [keyA, keyB],
            senderEmail: "unmatched@example.org",
            defaultFingerprint: keyB.fingerprint)
        XCTAssertNil(selected)
    }

    func testSelectSigningKey_skipsRevokedAndExpiredDefault() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let revokedDefault = KeyInfo(
            fingerprint: "1111111111111111111111111111111111111111",
            keyID: "11111111",
            email: "user@example.com",
            name: "Revoked",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: nil,
            isRevoked: true, capabilities: .init(sign: true))
        let expiredKey = KeyInfo(
            fingerprint: "2222222222222222222222222222222222222222",
            keyID: "22222222",
            email: "user@example.com",
            name: "Expired",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: Date(timeIntervalSince1970: 1_700_000_000),
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))
        let validKey = KeyInfo(
            fingerprint: "3333333333333333333333333333333333333333",
            keyID: "33333333",
            email: "user@example.com",
            name: "Valid",
            trustLevel: .ultimate,
            validity: .ultimate,
            hasSecretKey: true,
            expiresAt: Date(timeIntervalSince1970: 1_900_000_000),
            isRevoked: false, capabilities: .init(sign: true, encrypt: true, decrypt: true))

        let selected = KeyInfo.selectSenderKey(for: .signing,
            from: [revokedDefault, expiredKey, validKey],
            senderEmail: "user@example.com",
            defaultFingerprint: revokedDefault.fingerprint,
            now: now)
        XCTAssertEqual(selected?.fingerprint, validKey.fingerprint)
    }

    func testParseColonOutput_ignoresSecKeyRecords_whenWantingPublic() {
        let output = """
            sec:u:4096:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:u::::1600000001::UID_HASH::Alice <alice@example.com>:::::::::0:
            """
        let keys = svc.parseColonOutput(output, wantSecretKeys: false)
        XCTAssertTrue(keys.isEmpty, "sec record must be ignored when wantSecretKeys=false")
    }

    func testParseColonOutput_multipleTrustLevels() {
        // Smoke-test all TrustLevel raw values round-trip through the parser
        let levels: [(String, TrustLevel)] = [("?", .unknown), ("-", .none), ("m", .marginal), ("f", .full), ("u", .ultimate)]
        for (raw, expected) in levels {
            let output = """
                pub:f:4096:1:AABBCCDD11223344:1600000000:::\(raw):
                fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
                uid:f::::1600000001::H::Test <test@example.com>:::::::::0:
                """
            let keys = svc.parseColonOutput(output, wantSecretKeys: false)
            XCTAssertEqual(keys.first?.trustLevel, expected, "raw='\(raw)' should map to \(expected)")
        }
    }

    // MARK: - parseDecryptStatus

    func testXPCReplyAndDisconnectOnlyResumeOnce() async throws {
        let value: Int = try await withCheckedThrowingContinuation { continuation in
            let relay = OneShotRelay(continuation)
            relay.resume(returning: 42)
            relay.resume(throwing: URLError(.networkConnectionLost))
        }
        XCTAssertEqual(value, 42)
        do {
            let _: Int = try await withCheckedThrowingContinuation { continuation in
                let relay = OneShotRelay(continuation)
                relay.resume(throwing: URLError(.networkConnectionLost))
                relay.resume(returning: 42)
            }
            XCTFail("Expected a disconnect")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
        }
    }

    func testExplicitDecryptionFailureOutranksSuccessAndSignature() {
        let status = "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODSIG ABC Alice\n[GNUPG:] DECRYPTION_FAILED"
        XCTAssertEqual(svc.decryptionFailure(status: status, exitCode: 0), .gpgFailed)
        XCTAssertEqual(svc.decryptionFailure(status: status + "\n[GNUPG:] BADMDC", exitCode: 2), .integrityFailure)
        XCTAssertNil(svc.decryptionFailure(status: "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] NO_PUBKEY ABC", exitCode: 2))
    }

    func testMissingSecretKeyOnlyFailsWhenNoRecipientSucceeded() {
        let status = "[GNUPG:] NO_SECKEY ABC"
        XCTAssertEqual(svc.decryptionFailure(status: status, exitCode: 2), .missingSecretKey)
        XCTAssertNil(svc.decryptionFailure(status: status + "\n[GNUPG:] DECRYPTION_OKAY", exitCode: 0))
    }

    func testTemporaryDecryptionFailures() {
        for code in [77, 78, 16383] {
            XCTAssertEqual(svc.decryptionFailure(status: "[GNUPG:] ERROR pkdecrypt_failed \(code)", exitCode: 2), .agentUnavailable)
        }
        let cancel = "[GNUPG:] FAILURE decrypt \(65536 + 99)\n[GNUPG:] DECRYPTION_FAILED"
        XCTAssertEqual(svc.decryptionFailure(status: cancel, exitCode: 2), .promptCancelled)
        XCTAssertEqual(svc.decryptionFailure(status: "[GNUPG:] NODATA 1", exitCode: 2), .incompleteMessage)
        XCTAssertNil(svc.decryptionFailure(status: "[GNUPG:] GOODSIG ABC [GNUPG:] BADMDC", exitCode: 0))
    }

    func testParseDecryptStatus_encryptedOnly() {
        let statusText = """
            gpg: encrypted with rsa4096 key
            [GNUPG:] ENC_TO AABBCCDD11223344 1 0
            [GNUPG:] DECRYPTION_OKAY
            """
        let status = svc.parseDecryptStatus(status: statusText)
        if case .encrypted(let signers) = status {
            XCTAssertTrue(signers.isEmpty)
        } else {
            XCTFail("Expected .encrypted, got \(status)")
        }
    }

    func testParseDecryptStatus_encryptedAndSigned() {
        // GOODSIG followed by VALIDSIG (which provides the full fingerprint)
        let statusText = """
            [GNUPG:] ENC_TO AABBCCDD11223344 1 0
            [GNUPG:] DECRYPTION_OKAY
            [GNUPG:] GOODSIG AABBCCDD11223344 Alice Wonderland <alice@example.com>
            [GNUPG:] VALIDSIG AABBCCDD112233441122334411223344AABBCCDD 2021-01-01 1609459200 0 4 0 1 8 00 AABBCCDD112233441122334411223344AABBCCDD
            """
        let status = svc.parseDecryptStatus(status: statusText)
        if case .encrypted(let signers) = status {
            XCTAssertEqual(signers.count, 1)
            XCTAssertEqual(signers[0].email,       "alice@example.com")
            XCTAssertEqual(signers[0].keyID,       "AABBCCDD11223344")
            XCTAssertEqual(signers[0].fingerprint, "AABBCCDD112233441122334411223344AABBCCDD")
        } else {
            XCTFail("Expected .encrypted(signers:), got \(status)")
        }
    }

    func testParseDecryptStatus_signedOnly() {
        // GOODSIG without DECRYPTION_OKAY → signed but not encrypted
        let statusText = """
            [GNUPG:] GOODSIG AABBCCDD11223344 Bob <bob@example.com>
            [GNUPG:] VALIDSIG AABBCCDD112233441122334411223344AABBCCDD 2021-01-01 1609459200
            """
        let status = svc.parseDecryptStatus(status: statusText)
        if case .signed(let signers) = status {
            XCTAssertEqual(signers.count, 1)
            XCTAssertEqual(signers[0].email, "bob@example.com")
        } else {
            XCTFail("Expected .signed, got \(status)")
        }
    }

    func testParseDecryptStatus_badSig() {
        let statusText = """
            [GNUPG:] DECRYPTION_OKAY
            [GNUPG:] BADSIG AABBCCDD11223344 Eve Attacker
            """
        let status = svc.parseDecryptStatus(status: statusText)
        if case .signatureInvalid(let reason) = status {
            XCTAssert(reason.contains("AABBCCDD11223344"), "reason=\(reason)")
        } else {
            XCTFail("Expected .signatureInvalid, got \(status)")
        }
    }

    func testParseDecryptStatus_noPubKey() {
        let statusText = "[GNUPG:] NO_PUBKEY DEADBEEFDEADBEEF"
        let status = svc.parseDecryptStatus(status: statusText)
        if case .keyNotFound(let keyID) = status {
            XCTAssertEqual(keyID, "DEADBEEFDEADBEEF")
        } else {
            XCTFail("Expected .keyNotFound, got \(status)")
        }
    }

    func testParseDecryptStatus_plain() {
        let status = svc.parseDecryptStatus(status: "gpg: no encrypted data found")
        XCTAssertEqual(status, .plain)
    }

    func testParseDecryptStatus_doesNotParseStatusTextInsideOtherOutput() {
        let status = svc.parseDecryptStatus(
            status: """
                gpg: [GNUPG:] DECRYPTION_OKAY
                [GNUPG:] GOODSIG AABBCCDD11223344 Mallory [GNUPG:] DECRYPTION_OKAY <mallory@example.com>
                [GNUPG:] VALIDSIG AABBCCDD112233441122334411223344AABBCCDD 2021-01-01 1609459200
                """)
        guard case .signed = status else {
            return XCTFail("User-ID text must not make a signed message appear encrypted: \(status)")
        }
    }

    func testParseDecryptStatus_expiredAndRevokedKeysAreInvalid() {
        for keyword in ["EXPKEYSIG", "REVKEYSIG", "EXPSIG"] {
            let status = svc.parseDecryptStatus(
                status: "[GNUPG:] \(keyword) AABBCCDD11223344 Alice <alice@example.com>")
            guard case .signatureInvalid = status else {
                XCTFail("Expected \(keyword) to be invalid, got \(status)")
                continue
            }
        }
    }

    // MARK: - parseVerifyStatus

    func testParseVerifyStatus_goodSig() {
        let statusText = """
            [GNUPG:] GOODSIG AABBCCDD11223344 Alice Wonderland <alice@example.com>
            [GNUPG:] VALIDSIG AABBCCDD112233441122334411223344AABBCCDD 2021-01-01 1609459200
            """
        let status = svc.parseVerifyStatus(status: statusText)
        if case .signed(let signers) = status {
            XCTAssertEqual(signers.count, 1)
            XCTAssertEqual(signers[0].email,       "alice@example.com")
            XCTAssertEqual(signers[0].keyID,       "AABBCCDD11223344")
            XCTAssertEqual(signers[0].fingerprint, "AABBCCDD112233441122334411223344AABBCCDD")
        } else {
            XCTFail("Expected .signed, got \(status)")
        }
    }

    func testParseVerifyStatus_goodSig_noEmail_fallsBackToName() {
        // GOODSIG with a plain name (no <email>) → name is used as email field
        let statusText = """
            [GNUPG:] GOODSIG AABBCCDD11223344 Just A Name
            [GNUPG:] VALIDSIG AABBCCDD112233441122334411223344AABBCCDD 2021-01-01 1609459200
            """
        let status = svc.parseVerifyStatus(status: statusText)
        if case .signed(let signers) = status {
            XCTAssertFalse(signers[0].email.isEmpty)
        } else {
            XCTFail("Expected .signed, got \(status)")
        }
    }

    func testParseVerifyStatus_badSig() {
        let status = svc.parseVerifyStatus(status: "[GNUPG:] BADSIG AABBCCDD11223344 Eve Attacker")
        if case .signatureInvalid(_) = status { /* pass */ }
        else { XCTFail("Expected .signatureInvalid, got \(status)") }
    }

    func testParseVerifyStatus_doesNotParseStatusKeywordInsideUid() {
        let status = svc.parseVerifyStatus(
            status: "[GNUPG:] BADSIG AABBCCDD11223344 Mallory [GNUPG:] GOODSIG AABBCCDD11223344 <alice@example.com>")
        guard case .signatureInvalid = status else {
            return XCTFail("A status-like string in the user ID must not validate a bad signature")
        }
    }

    func testParseVerifyStatus_noPubKey() {
        let status = svc.parseVerifyStatus(status: "[GNUPG:] NO_PUBKEY DEADBEEFDEADBEEF")
        if case .keyNotFound(let keyID) = status {
            XCTAssertEqual(keyID, "DEADBEEFDEADBEEF")
        } else {
            XCTFail("Expected .keyNotFound, got \(status)")
        }
    }

    func testParseVerifyStatus_doesNotAcceptHumanReadableOutput() {
        let status = svc.parseVerifyStatus(status: "gpg: Good signature from \"Alice\"")
        if case .signatureInvalid = status { /* pass */ }
        else { XCTFail("Expected .signatureInvalid without machine status, got \(status)") }
    }

    func testParseVerifyStatus_unknownFailure() {
        let status = svc.parseVerifyStatus(status: "gpg: something went wrong")
        if case .signatureInvalid(_) = status { /* pass */ }
        else { XCTFail("Expected .signatureInvalid for unrecognised status output, got \(status)") }
    }

    func testHasStatusRequiresAnExactStatusKeyword() {
        XCTAssertTrue(svc.hasStatus("DECRYPTION_OKAY", in: "[GNUPG:] DECRYPTION_OKAY"))
        XCTAssertFalse(svc.hasStatus(
            "DECRYPTION_OKAY",
            in: "[GNUPG:] BADSIG AABBCCDD Mallory [GNUPG:] DECRYPTION_OKAY"))
    }

    func testParseVerifyStatus_requiresValidSigAndRejectsExpiredOrRevokedKeys() {
        let onlyGoodSig = svc.parseVerifyStatus(
            status: "[GNUPG:] GOODSIG AABBCCDD11223344 Alice <alice@example.com>")
        guard case .signatureInvalid = onlyGoodSig else {
            return XCTFail("GOODSIG without VALIDSIG must not be accepted")
        }

        for keyword in ["EXPKEYSIG", "REVKEYSIG", "EXPSIG"] {
            let status = svc.parseVerifyStatus(
                status: "[GNUPG:] \(keyword) AABBCCDD11223344 Alice <alice@example.com>")
            guard case .signatureInvalid = status else {
                XCTFail("Expected \(keyword) to be invalid, got \(status)")
                continue
            }
        }
    }

    func testCheckingSenderIdentity() {
        let signer = Signer(email: "alice@example.com", keyID: "AABBCCDD",
                            fingerprint: "AABBCCDD112233441122334411223344AABBCCDD",
                            trustLevel: .unknown)
        let signed = SecurityStatus.signed(signers: [signer])
        XCTAssertEqual(signed.checkingSenderIdentity(from: "ALICE@example.com"), signed)

        let mismatch = signed.checkingSenderIdentity(from: "mallory@example.com")
        guard case .signatureInvalid(let reason) = mismatch else {
            return XCTFail("Expected sender mismatch to invalidate the signature")
        }
        XCTAssertTrue(reason.contains("alice@example.com"))
        XCTAssertTrue(reason.contains("mallory@example.com"))

        guard case .signatureInvalid = signed.checkingSenderIdentity(from: nil) else {
            return XCTFail("A signature without a usable From address must not authenticate")
        }
    }

    // MARK: - extractFromEmail

    func testExtractFromEmail_angleFormat() {
        let msg = "From: Alice Wonderland <alice@example.com>\nTo: bob@example.com\n\nHello"
        XCTAssertEqual(svc.extractFromEmail(from: msg.data(using: .utf8)!), "alice@example.com")
    }

    func testExtractFromEmail_plainEmail() {
        let msg = "From: alice@example.com\nTo: bob@example.com\n\nHello"
        XCTAssertEqual(svc.extractFromEmail(from: msg.data(using: .utf8)!), "alice@example.com")
    }

    func testExtractFromEmail_noFromHeader() {
        let msg = "To: bob@example.com\n\nHello"
        XCTAssertNil(svc.extractFromEmail(from: msg.data(using: .utf8)!))
    }

    func testExtractFromEmail_caseInsensitive() {
        let msg = "FROM: alice@example.com\n\nHello"
        XCTAssertEqual(svc.extractFromEmail(from: msg.data(using: .utf8)!), "alice@example.com")
    }

    // MARK: - parseImportedFingerprint

    func testParseImportedFingerprint_valid() {
        let output = """
            [GNUPG:] IMPORT_OK 1 AABBCCDD112233441122334411223344AABBCCDD
            [GNUPG:] IMPORT_RES 1 0 1 0 0 0 0 0 0 0 0
            """
        XCTAssertEqual(
            svc.parseImportedFingerprint(from: output),
            "AABBCCDD112233441122334411223344AABBCCDD"
        )
    }

    func testParseImportedFingerprint_notFound() {
        let output = "[GNUPG:] IMPORT_RES 0 0 0 0 0 0 0 0 0 0 0"
        XCTAssertNil(svc.parseImportedFingerprint(from: output))
    }

    func testParseImportedFingerprint_multipleImports_returnsFirst() {
        let output = """
            [GNUPG:] IMPORT_OK 1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
            [GNUPG:] IMPORT_OK 1 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
            """
        XCTAssertEqual(
            svc.parseImportedFingerprint(from: output),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
    }

    func testSenderStopsAtMixedHeaderSeparator() {
        let data = Data("Subject: Hello\n\r\nFrom: body@example.org\r\n\r\nBody".utf8)
        XCTAssertNil(svc.extractFromEmail(from: data))
    }

    func testSingleFromMailbox() {
        for value in [
            #""alice@example.org" <alice@example.org>"#,
            "Alice (office (team)) <alice@example.org>",
            "=?UTF-8?Q?Alice?=\r\n\t<alice@example.org>",
            "alice@example.org (office)"
        ] {
            let data = Data("From: \(value)\r\nSubject: Hello\r\n\r\nBody".utf8)
            XCTAssertEqual(svc.extractFromEmail(from: data), "alice@example.org", value)
        }
        XCTAssertEqual(SenderAddress.mailbox("Änne <änne@example.org>"), "änne@example.org")
        XCTAssertEqual(SenderAddress.mailbox(#""a,b"@example.org"#), #""a,b"@example.org"#)
    }

    func testAmbiguousOrMissingSenderIsRejected() {
        for headers in [
            "From: a@example.org, b@example.org",
            "From: <a@example.org> <b@example.org>",
            "From: a@example.org\nFROM: b@example.org",
            "From: a@example.org <b@example.org>",
            "From: <a@example.org> trailing",
            "From: (unclosed <a@example.org>",
            "Subject: no sender"
        ] {
            let data = Data("\(headers)\n\nFrom: body@example.org\r\n\r\n".utf8)
            XCTAssertNil(svc.extractFromEmail(from: data), headers)
        }
    }

    func testCachedAndVerifiedSenderUseActiveUIDValidity() throws {
        let listing = """
            sec:u:2048:1:AABBCCDD11223344:1600000000:::u:
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:u::::::::Primary <primary@example.org>:
            uid:m::::::::Alias <alias@example.org>:
            uid:r::::::::Revoked <old@example.org>:
            uid:e::::::::Expired <expired@example.org>:
            uid:i::::::::Invalid <invalid@example.org>:
            """
        let key = try XCTUnwrap(svc.parseColonOutput(listing, wantSecretKeys: true).first)
        let signer = Signer(email: key.email, keyID: key.keyID, fingerprint: key.fingerprint,
                            trustLevel: key.validity, uidValidity: key.uidValidity)
        let raw = SecurityStatus.encrypted(signers: [signer])
        let verified = raw.checkingSenderIdentity(from: "ALIAS@example.org")
        let cached = SecurityStatus.outgoing(encrypted: true, signed: true, senderKey: key,
                                             sender: "alias@example.org")
        XCTAssertEqual(cached, verified)
        guard case .encrypted(let signers) = verified else { return XCTFail("Missing signature") }
        XCTAssertEqual(signers.first?.email, "alias@example.org")
        XCTAssertEqual(signers.first?.trustLevel, .marginal)
        for name in ["old", "expired", "invalid", "unknown"] {
            guard case .signatureInvalid = raw.checkingSenderIdentity(from: name + "@example.org")
            else { return XCTFail("Accepted inactive or unknown UID") }
        }
        let unsigned = SecurityStatus.outgoing(encrypted: true, signed: false, senderKey: key,
                                               sender: key.email)
        XCTAssertEqual(unsigned, .encrypted(signers: []))
    }
}

extension ParsingTests {
    private func usageKey(_ flags: String, state: String = "u", token: String = "+",
                          subkeys: String = "", secret: Bool = true) throws -> KeyInfo {
        let listing = """
            \(secret ? "sec" : "pub"):\(state):2048:1:1234:1600000000:::u:::\(flags):::\(token):
            fpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:
            uid:u::::::::Alice <alice@example.org>:
            \(subkeys)
            """
        let key = try XCTUnwrap(svc.parseColonOutput(listing, wantSecretKeys: secret).first)
        return try JSONDecoder().decode(KeyInfo.self, from: JSONEncoder().encode(key))
    }

    func testUnavailableKeysNeverBecomeCandidates() throws {
        for state in ["d", "r", "i", "e"] {
            let key = try usageKey("seSE", state: state)
            XCTAssertFalse(key.supports(.signing))
            XCTAssertFalse(key.supports(.sentCopy))
            XCTAssertFalse(key.canEncryptTo(key.email))
        }
        for flags in ["seSED", "se", "", "caCA"] {
            let key = try usageKey(flags)
            XCTAssertFalse(key.supports(.signing))
            XCTAssertFalse(key.supports(.sentCopy))
            XCTAssertFalse(key.canEncryptTo(key.email))
        }
    }

    func testCardSubkeysAndUnavailableSecretMaterial() throws {
        let key = try usageKey("cESC", token: "#", subkeys: """
            ssb:u:2048:1:1234:1600000000::::::s:::D27600012401:
            ssb:u:2048:1:5678:1600000000::::::e:::#:
            """)
        XCTAssertTrue(key.supports(.signing))
        XCTAssertTrue(key.canEncryptTo(key.email))
        XCTAssertFalse(key.supports(.sentCopy))
        let encryption = try usageKey("scESC", token: "#", subkeys:
            "ssb:u:2048:1:5678:1600000000::::::e:::+:")
        XCTAssertTrue(encryption.supports(.sentCopy))
        XCTAssertFalse(encryption.supports(.signing))
    }

    func testUnusableSecretSubkeysAreSkipped() throws {
        let key = try usageKey("cESC", subkeys: """
            ssb:r:2048:1:1234:1600000000::::::s:::+:
            ssb:u:2048:1:5678:1600000000:1600000001:::::e:::+:
            """)
        XCTAssertFalse(key.supports(.signing))
        XCTAssertFalse(key.supports(.sentCopy))
    }

    func testRecipientRevalidationRequiresSameActiveEncryptionKey() throws {
        let key = try usageKey("scESC", secret: false)
        XCTAssertFalse(key.supports(.signing))
        XCTAssertFalse(key.supports(.sentCopy))
        let recipients = [key.email: key.fingerprint]
        XCTAssertNoThrow(try KeyInfo.validateRecipients(recipients, against: [key]))
        XCTAssertThrowsError(try KeyInfo.validateRecipients(recipients, against: []))
        XCTAssertThrowsError(try KeyInfo.validateRecipients(recipients, against: [usageKey("scSC")]))
        XCTAssertThrowsError(try KeyInfo.validateRecipients(recipients, against: [usageKey("scESCD")]))
        XCTAssertThrowsError(try KeyInfo.validateRecipients([key.email: "OTHER"], against: [key]))
        XCTAssertThrowsError(try KeyInfo.validateRecipients(["other@example.org": key.fingerprint], against: [key]))
    }
}
