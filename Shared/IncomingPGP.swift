import Foundation

/// Shared by the MailKit preflight and the host. A PGP attachment alone
/// must not replace the readable body of an ordinary email.
nonisolated enum IncomingPGP {
    enum Kind { case signed, encrypted, mixedInline }

    struct Inline {
        let before: Substring
        let armor: Substring
        let after: Substring

        var hasSurroundingText: Bool {
            before.contains { !$0.isWhitespace } || after.contains { !$0.isWhitespace }
        }
    }

    enum Content {
        case mime(Data)
        case inline(Inline)

        var payload: Data {
            switch self {
            case .mime(let bytes): return bytes
            case .inline(let block): return Data(block.armor.utf8)
            }
        }
    }

    private static let begin = "-----BEGIN PGP MESSAGE-----"
    private static let end = "-----END PGP MESSAGE-----"
    private static let marker = Data(begin.utf8)
    private static let signedMarker = Data("-----BEGIN PGP SIGNED MESSAGE-----".utf8)
    // A plaintext prefix can shift the armor relative to Base64 triplets.
    // A second group also covers a normal line wrap inside the first one.
    private static let base64Markers = [0, 1, 2, 12, 13, 14].map {
        marker.dropFirst($0).prefix(6).base64EncodedData()
    }
    private static let gatewayMarker = Data("pgp-encrypted".utf8)

    static func classify(_ data: Data) -> Kind? {
        guard let root = Part(data) else { return nil }
        switch root.type {
        case "multipart/signed":
            return root.hasProtocol("application/pgp-signature") ? .signed : nil
        case "multipart/encrypted":
            return root.hasProtocol("application/pgp-encrypted") ? .encrypted : nil
        default:
            // Skip MIME traversal on ordinary messages. The base64 prefix is
            // only a hint: the decoded text part must contain a complete block.
            let possibleArmor = data.range(of: marker) != nil || base64Markers.contains { data.range(of: $0) != nil }
                || data.range(of: gatewayMarker) != nil
            if possibleArmor, let payload = content(root, depth: 0) {
                if case .inline(let block) = payload, block.hasSurroundingText { return .mixedInline }
                return .encrypted
            }
            return data.range(of: signedMarker) == nil ? nil : .signed
        }
    }

    static func encryptedContent(in data: Data) -> Content? {
        guard let root = Part(data) else { return nil }
        return content(root, depth: 0)
    }

    private static func content(_ part: Part, depth: Int) -> Content? {
        guard depth < 16, !part.isAttachment else { return nil }
        switch part.type {
        case "multipart/encrypted", "multipart/mixed", "multipart/alternative", "multipart/related":
            let children = part.children
            // Some Exchange gateways relabel the RFC 3156 pair as mixed.
            let gatewayPair = part.type == "multipart/mixed" && children.count == 2
                && children.contains { $0.type == "application/pgp-encrypted" }
            if part.type == "multipart/encrypted" || gatewayPair {
                let candidates = children.filter { $0.type == "application/octet-stream" }
                guard candidates.count == 1, let bytes = candidates.first?.decoded,
                      !bytes.isEmpty else { return nil }
                return .mime(bytes)
            }
            for child in children {
                if let result = content(child, depth: depth + 1) { return result }
            }
            return nil
        case "text/plain":
            guard let bytes = part.decoded, let text = String(data: bytes, encoding: .utf8),
                  let start = text.range(of: begin),
                  let finish = text.range(of: end, range: start.upperBound..<text.endIndex) else { return nil }
            return .inline(Inline(before: text[..<start.lowerBound],
                                  armor: text[start.lowerBound..<finish.upperBound],
                                  after: text[finish.upperBound...]))
        default:
            return nil
        }
    }

    static func isFileAttachment(_ headers: String, contentType: String) -> Bool {
        let disposition = header("content-disposition", in: headers) ?? ""
        let kind = disposition.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces)
        return kind.lowercased() == "attachment"
            || disposition.range(of: #";\s*filename(?:\*\d*)?\*?\s*="#, options: [.regularExpression, .caseInsensitive]) != nil
            || contentType.range(of: #";\s*name(?:\*\d*)?\*?\s*="#, options: [.regularExpression, .caseInsensitive]) != nil
    }

    private struct Part {
        let headers: String
        let body: Data
        let contentType: String
        let type: String

        init?(_ data: Data) {
            guard let separator = MIMEBoundary.separator(in: data) else { return nil }
            headers = String(decoding: data[..<separator.lowerBound], as: UTF8.self)
            body = data[separator.upperBound...]
            contentType = header("content-type", in: headers) ?? "text/plain; charset=utf-8"
            type = contentType.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces).lowercased()
        }

        func hasProtocol(_ value: String) -> Bool {
            parameter("protocol", in: contentType)?.lowercased() == value
        }

        var isAttachment: Bool {
            isFileAttachment(headers, contentType: contentType)
        }

        var children: [Part] {
            guard let boundary = parameter("boundary", in: contentType) else { return [] }
            return MIMEBoundary.parts(in: body, boundary: boundary).compactMap(Part.init)
        }

        var decoded: Data? {
            switch header("content-transfer-encoding", in: headers)?.lowercased() {
            case "base64":
                return Data(base64Encoded: body.filter { ![9, 10, 13, 32].contains($0) })
            case "quoted-printable": return quotedPrintable(body)
            default: return body
            }
        }
    }

    static func header(_ name: String, in headers: String) -> String? {
        let prefix = name.lowercased() + ":"
        var value: String?
        for line in headers.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n") {
            if value != nil {
                guard line.hasPrefix(" ") || line.hasPrefix("\t") else { break }
                value?.append(" " + line.trimmingCharacters(in: .whitespaces))
            } else if line.lowercased().hasPrefix(prefix) {
                value = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return value
    }

    static func parameter(_ name: String, in field: String) -> String? {
        var quoted = false
        let fields = field.split { character in
            if character == "\"" { quoted.toggle() }
            return character == ";" && !quoted
        }
        for item in fields.dropFirst() {
            let pair = item.split(separator: "=", maxSplits: 1)
            guard pair.count == 2, pair[0].trimmingCharacters(in: .whitespaces).lowercased() == name else { continue }
            let value = pair[1].trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("\""), value.hasSuffix("\"") { return String(value.dropFirst().dropLast()) }
            return value
        }
        return nil
    }

    /// Decode a quoted-printable encoded body (RFC 2045) into raw bytes.
    /// Decoding to Data first preserves multi-byte UTF-8 sequences (e.g. =C3=A9 → é)
    /// instead of mapping each =XX byte to a separate UnicodeScalar.
    static func quotedPrintable(_ data: Data) -> Data {
        let bytes = Array(data)
        var result: [UInt8] = []
        result.reserveCapacity(bytes.count)

        func isHex(_ b: UInt8) -> Bool {
            (48...57).contains(b) || (65...70).contains(b) || (97...102).contains(b)
        }
        func hexVal(_ b: UInt8) -> UInt8 {
            switch b {
            case 48...57:  return b - 48
            case 65...70:  return b - 55
            default:       return b - 87
            }
        }

        var i = 0
        while i < bytes.count {
            if bytes[i] == 61 { // '='
                // soft line break =\r\n
                if i + 2 < bytes.count, bytes[i+1] == 13, bytes[i+2] == 10 { i += 3; continue }
                // soft line break =\n
                if i + 1 < bytes.count, bytes[i+1] == 10 { i += 2; continue }
                // =XX hex pair
                if i + 2 < bytes.count, isHex(bytes[i+1]), isHex(bytes[i+2]) {
                    result.append((hexVal(bytes[i+1]) << 4) | hexVal(bytes[i+2]))
                    i += 3; continue
                }
            }
            result.append(bytes[i])
            i += 1
        }
        return Data(result)
    }
}
