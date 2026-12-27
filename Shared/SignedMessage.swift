import Foundation

/// Mail displays the first MIME entity unchanged. Only GPG needs canonical CRLF.
struct SignedMessage {
    let displayData: Data
    let signature: Data
    var verificationData: Data { Self.canonical(displayData) }

    static func canonical(_ bytes: Data) -> Data {
        var result = Data()
        result.reserveCapacity(bytes.count)
        var previous: UInt8?
        for byte in bytes {
            if byte == 10 && previous != 13 { result.append(13) }
            result.append(byte)
            previous = byte
        }
        return result
    }

    /// Convert only header fields to text. Bodies may use arbitrary charsets.
    private static func split(_ data: Data) -> (type: String, body: Data)? {
        guard let separator = MIMEBoundary.separator(in: data) else { return nil }
        let headers = String(decoding: data[..<separator.lowerBound], as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\n\t", with: " ")
            .replacingOccurrences(of: "\n ", with: " ")
        guard let field = headers.split(separator: "\n").first(where: {
            $0.lowercased().hasPrefix("content-type:")
        }) else { return nil }
        return (field.dropFirst("content-type:".count).trimmingCharacters(in: .whitespaces),
                data[separator.upperBound...])
    }

    init?(_ data: Data) {
        guard let outer = Self.split(data),
              outer.type.lowercased().hasPrefix("multipart/signed;"),
              let parameter = outer.type.range(of: #";[ \t]*boundary[ \t]*=[ \t]*"#,
                                               options: [.regularExpression, .caseInsensitive]) else { return nil }
        let value = outer.type[parameter.upperBound...]
        let boundary = value.first == "\"" ? value.dropFirst().prefix { $0 != "\"" }
            : value.prefix { $0 != ";" && !$0.isWhitespace }
        let parts = MIMEBoundary.parts(in: outer.body, boundary: String(boundary))
        guard parts.count == 2, let detached = Self.split(parts[1]),
              detached.type.lowercased().split(separator: ";").first == "application/pgp-signature"
        else { return nil }

        var armor = detached.body
        while let byte = armor.last, [9, 10, 13, 32].contains(byte) { armor = armor.dropLast() }
        guard !armor.isEmpty else { return nil }
        displayData = Data(parts[0])
        signature = Data(armor)
    }
}
