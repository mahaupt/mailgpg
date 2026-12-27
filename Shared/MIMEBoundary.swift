import Foundation

/// A later blank line in an attachment must never take precedence over the
/// first header/body separator, even when the two use different line endings.
nonisolated enum MIMEBoundary {
    static func separator(in data: Data) -> Range<Data.Index>? {
        let breaks = [Data([10, 10]), Data([10, 13, 10])]
        guard let match = breaks.compactMap({ data.range(of: $0) })
            .min(by: { $0.lowerBound < $1.lowerBound }) else { return nil }

        let start = match.lowerBound
        if start > data.startIndex, data[start - 1] == 13 {
            return (start - 1)..<match.upperBound
        }
        return match
    }

    /// Only complete delimiter lines separate MIME parts. A short boundary
    /// such as "B" also occurs inside ASCII armor ("-----BEGIN ...").
    static func parts(in body: Data, boundary: String) -> [Data] {
        guard !boundary.isEmpty else { return [] }
        let delimiter = Data(("--" + boundary).utf8)
        let closing = delimiter + Data("--".utf8)
        var parts: [Data] = []
        var start: Int?
        for var line in body.split(separator: 10, omittingEmptySubsequences: false) {
            guard line.starts(with: delimiter) else { continue }
            let next = line.endIndex + 1
            while let byte = line.last, [9, 13, 32].contains(byte) { line = line.dropLast() }
            guard line == delimiter || line == closing else { continue }
            if let start {
                guard line.startIndex > start else { return [] }
                // The newline before a delimiter belongs to the delimiter.
                var part = body[start..<(line.startIndex - 1)]
                if part.last == 13 { part = part.dropLast() }
                parts.append(part)
            }
            if line == closing { return parts }
            start = next
        }
        return []
    }
}
