import CoreGraphics
import Foundation

/// Validates and sanitizes embedded ICC color profiles (R3-08).
///
/// Canonical OS color profiles (Display P3, sRGB, etc.) are passed through unchanged because their
/// bytes are OS constants with no user, display, or creator identity. Any custom profile is
/// strictly validated and rebuilt with:
/// - identifying header fields zeroed (CMM, creation date, platform, manufacturer, model, attributes, creator, ID, reserved),
/// - only color-math tags retained (dropping `desc`, `dscm`, `cprt`, `dmnd`, `dmdd`, `vued`, `targ`, and private tags),
/// - minimal generic `desc` ("RGB"/"Gray"/"CMYK") and `cprt` ("none") tags,
/// - tightly packed 4-byte-aligned tag payloads with zero padding (eliminating unreferenced/smuggled bytes).
enum ICCSanitizer {
    static let maxProfileBytes = 64 * 1024

    private static let allowedClasses: Set<String> = ["mntr", "scnr", "prtr", "spac", "abst"]
    private static let allowedColorSpaces: Set<String> = ["RGB ", "GRAY", "CMYK"]
    private static let allowedPCS: Set<String> = ["XYZ ", "Lab "]

    private static let colorMathTags: Set<String> = [
        "wtpt", "bkpt",
        "rXYZ", "gXYZ", "bXYZ",
        "rTRC", "gTRC", "bTRC", "kTRC",
        "chad",
        "A2B0", "A2B1", "A2B2", "B2A0", "B2A1", "B2A2",
        "D2B0", "D2B1", "D2B2", "B2D0", "B2D1", "B2D2",
        "gamt", "lumi", "cicp", "cprm", "rig0", "rig2",
    ]

    static let canonicalProfiles: Set<Data> = {
        let names: [CFString] = [
            CGColorSpace.displayP3,
            CGColorSpace.sRGB,
            CGColorSpace.extendedSRGB,
            CGColorSpace.linearSRGB,
            CGColorSpace.genericGrayGamma2_2,
            CGColorSpace.adobeRGB1998,
            CGColorSpace.itur_709,
            CGColorSpace.itur_2020,
            CGColorSpace.dcip3,
            CGColorSpace.genericRGBLinear,
            CGColorSpace.acescgLinear,
            CGColorSpace.rommrgb,
        ]
        var result = Set<Data>()
        for name in names {
            if let space = CGColorSpace(name: name), let data = space.copyICCData() as Data? {
                result.insert(data)
            }
        }
        return result
    }()

    static let canonicalProfileNames: Set<String> = {
        var names = Set<String>()
        for data in canonicalProfiles {
            if let space = CGColorSpace(iccData: data as CFData), let name = space.name as String? {
                names.insert(name)
            }
        }
        names.insert("Display P3")
        names.insert("sRGB IEC61966-2.1")
        return names
    }()

    static func isCanonical(_ raw: Data) -> Bool {
        let data = raw.startIndex == 0 ? raw : Data(raw)
        return canonicalProfiles.contains(data)
    }

    static func isClean(_ raw: Data) -> Bool {
        let data = raw.startIndex == 0 ? raw : Data(raw)
        if isCanonical(data) { return true }
        guard let parsed = try? parseAndValidate(data) else { return false }
        // Header identifying fields must be zeroed.
        let zeroRanges: [Range<Int>] = [4..<8, 24..<36, 40..<44, 48..<64, 80..<128]
        for range in zeroRanges {
            if data[range].contains(where: { $0 != 0 }) { return false }
        }
        let majorVersion = data[8]
        let expectedDesc = syntheticDescTag(colorSpace: parsed.colorSpace, majorVersion: majorVersion)
        let expectedCprt = syntheticCprtTag(majorVersion: majorVersion)
        var sawDesc = false
        var sawCprt = false
        for tag in parsed.tags {
            if tag.signature == "desc" {
                guard data[tag.offset..<(tag.offset + tag.size)] == expectedDesc else { return false }
                sawDesc = true
            } else if tag.signature == "cprt" {
                guard data[tag.offset..<(tag.offset + tag.size)] == expectedCprt else { return false }
                sawCprt = true
            } else if !colorMathTags.contains(tag.signature) {
                return false
            }
        }
        return sawDesc && sawCprt
    }

    /// The colour-math tags of each canonical profile that parses, so a profile that only differs from a system
    /// profile in its descriptive tags and header (another OS version's copy of Display P3, say) is replaced
    /// by the system profile's exact bytes and keeps its well-known name.
    private static let canonicalColorMath: [(math: [String: Data], bytes: Data)] = canonicalProfiles.compactMap { bytes in
        guard let parsed = try? parseAndValidate(bytes) else { return nil }
        let math = colorMath(parsed, in: bytes)
        return math.isEmpty ? nil : (math, bytes)
    }

    private static func colorMath(_ parsed: ParsedProfile, in data: Data) -> [String: Data] {
        var out: [String: Data] = [:]
        for tag in parsed.tags where colorMathTags.contains(tag.signature) {
            out[tag.signature] = Data(data[tag.offset..<(tag.offset + tag.size)])
        }
        return out
    }

    /// For files the scrubber encoded from pixels it tagged with a sanitized profile. Some encoders (PNG, TIFF)
    /// write CoreGraphics' own copy of that profile: Apple's CMM/platform/manufacturer/creator stamps, the
    /// encoding time and "Copyright Apple Inc., <year>". None of that comes from the source file, so it is
    /// accepted here; every other header field, the generic `desc`, and the colour-math-only tag set are
    /// still required. Never used to decide whether a source profile can be kept as it is.
    static func isCleanEncoderOutput(_ raw: Data) -> Bool {
        let data = raw.startIndex == 0 ? raw : Data(raw)
        if isClean(data) { return true }
        guard let parsed = try? parseAndValidate(data) else { return false }
        func field(_ r: Range<Int>, _ allowed: String) -> Bool {
            data[r].allSatisfy { $0 == 0 } || data[r].elementsEqual(allowed.utf8)
        }
        guard field(4..<8, "appl"), field(40..<44, "APPL"), field(48..<52, "APPL"), field(80..<84, "appl"),
              data[52..<64].allSatisfy({ $0 == 0 }), data[84..<128].allSatisfy({ $0 == 0 }) else { return false }
        let majorVersion = data[8]
        var sawDesc = false
        for tag in parsed.tags {
            let payload = Data(data[tag.offset..<(tag.offset + tag.size)])
            switch tag.signature {
            case "desc":
                guard payload == syntheticDescTag(colorSpace: parsed.colorSpace, majorVersion: majorVersion) else { return false }
                sawDesc = true
            case "cprt":
                guard payload == syntheticCprtTag(majorVersion: majorVersion) || isAppleCopyright(payload) else { return false }
            default:
                guard colorMathTags.contains(tag.signature) else { return false }
            }
        }
        return sawDesc
    }

    /// `text` or single-record `mluc` holding exactly "Copyright Apple Inc., <4 digits>".
    private static func isAppleCopyright(_ payload: Data) -> Bool {
        var text: String?
        if payload.starts(with: "text".utf8), payload.count > 9, payload.last == 0 {
            text = String(bytes: payload[8..<(payload.count - 1)], encoding: .ascii)
        } else if payload.starts(with: "mluc".utf8), payload.count >= 28,
                  payload[8..<12].elementsEqual([0, 0, 0, 1]) {
            let length = Int(payload[20]) << 24 | Int(payload[21]) << 16 | Int(payload[22]) << 8 | Int(payload[23])
            let offset = Int(payload[24]) << 24 | Int(payload[25]) << 16 | Int(payload[26]) << 8 | Int(payload[27])
            if offset == 28, length % 2 == 0, offset + length == payload.count {
                text = String(bytes: payload[28...], encoding: .utf16BigEndian)
            }
        }
        guard let text, text.hasPrefix("Copyright Apple Inc., ") else { return false }
        let year = text.dropFirst("Copyright Apple Inc., ".count)
        return year.count == 4 && year.allSatisfy(\.isASCII) && year.allSatisfy(\.isNumber)
    }

    static func sanitize(_ raw: Data) throws -> Data {
        let data = raw.startIndex == 0 ? raw : Data(raw)
        if isCanonical(data) { return data }
        let parsed = try parseAndValidate(data)
        let math = colorMath(parsed, in: data)
        if let match = canonicalColorMath.first(where: { $0.math == math && $0.bytes[12..<24] == data[12..<24] }) {
            return match.bytes
        }

        // Build cleaned 128-byte header.
        var header = Data(repeating: 0, count: 128)
        header.replaceSubrange(8..<24, with: data[8..<24])   // version, class, colorSpace, PCS
        header.replaceSubrange(36..<40, with: "acsp".utf8)
        header.replaceSubrange(44..<48, with: data[44..<48]) // profile flags
        header.replaceSubrange(64..<80, with: data[64..<80]) // rendering intent + PCS illuminant

        let majorVersion = data[8]
        let descBytes = syntheticDescTag(colorSpace: parsed.colorSpace, majorVersion: majorVersion)
        let cprtBytes = syntheticCprtTag(majorVersion: majorVersion)

        // Keep only color-math tags plus minimal synthetic desc/cprt.
        var kept: [(signature: String, payload: Data)] = [
            ("desc", descBytes),
            ("cprt", cprtBytes),
        ]
        for tag in parsed.tags where colorMathTags.contains(tag.signature) {
            kept.append((tag.signature, Data(data[tag.offset..<(tag.offset + tag.size)])))
        }
        // Require at least one color-math tag so we never emit an empty/broken profile.
        guard kept.count > 2 else { throw MetadataScrubber.Failure.cannotScrub }

        // Pack tag payloads tightly, deduplicating identical payloads (e.g. shared rTRC/gTRC/bTRC).
        let tagTableSize = 4 + kept.count * 12
        var dataSection = Data()
        var payloadOffsets: [Data: Int] = [:]
        var table = uint32(kept.count)

        for entry in kept {
            let relOffset: Int
            if let existing = payloadOffsets[entry.payload] {
                relOffset = existing
            } else {
                relOffset = dataSection.count
                payloadOffsets[entry.payload] = relOffset
                dataSection.append(entry.payload)
                let rem = dataSection.count % 4
                if rem != 0 {
                    dataSection.append(Data(repeating: 0, count: 4 - rem))
                }
            }
            let absOffset = 128 + tagTableSize + relOffset
            table.append(contentsOf: entry.signature.utf8)
            table.append(uint32(absOffset))
            table.append(uint32(entry.payload.count))
        }

        let totalLength = 128 + tagTableSize + dataSection.count
        guard totalLength <= maxProfileBytes else { throw MetadataScrubber.Failure.cannotScrub }
        header.replaceSubrange(0..<4, with: uint32(totalLength))

        var out = Data(capacity: totalLength)
        out.append(header)
        out.append(table)
        out.append(dataSection)
        // Verify CoreGraphics accepts the rebuilt profile.
        guard CGColorSpace(iccData: out as CFData) != nil else {
            throw MetadataScrubber.Failure.cannotScrub
        }
        return out
    }

    // MARK: Strict structural validation

    private struct TagEntry {
        let signature: String
        let offset: Int
        let size: Int
    }

    private struct ParsedProfile {
        let colorSpace: String
        let tags: [TagEntry]
    }

    private static func parseAndValidate(_ data: Data) throws -> ParsedProfile {
        guard data.count >= 132, data.count <= maxProfileBytes else {
            throw MetadataScrubber.Failure.cannotScrub
        }
        let declaredLength = try readUInt32(data, at: 0)
        guard declaredLength == data.count else { throw MetadataScrubber.Failure.cannotScrub }
        guard data[36..<40].elementsEqual("acsp".utf8) else { throw MetadataScrubber.Failure.cannotScrub }
        guard data[100..<128].allSatisfy({ $0 == 0 }) else { throw MetadataScrubber.Failure.cannotScrub }

        let deviceClass = String(decoding: data[12..<16], as: UTF8.self)
        let colorSpace = String(decoding: data[16..<20], as: UTF8.self)
        let pcs = String(decoding: data[20..<24], as: UTF8.self)
        guard allowedClasses.contains(deviceClass),
              allowedColorSpaces.contains(colorSpace),
              allowedPCS.contains(pcs) else {
            throw MetadataScrubber.Failure.cannotScrub
        }

        let tagCount = try readUInt32(data, at: 128)
        guard tagCount >= 1, tagCount <= 64 else { throw MetadataScrubber.Failure.cannotScrub }
        let tableEnd = 132 + tagCount * 12
        guard tableEnd <= data.count else { throw MetadataScrubber.Failure.cannotScrub }

        var seen = Set<String>()
        var tags: [TagEntry] = []
        tags.reserveCapacity(tagCount)
        var intervals: [(start: Int, end: Int, exactEnd: Int)] = []

        for i in 0..<tagCount {
            let base = 132 + i * 12
            let sigBytes = data[base..<(base + 4)]
            guard sigBytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }) else {
                throw MetadataScrubber.Failure.cannotScrub
            }
            let sig = String(decoding: sigBytes, as: UTF8.self)
            guard seen.insert(sig).inserted else { throw MetadataScrubber.Failure.cannotScrub }

            let offset = try readUInt32(data, at: base + 4)
            let size = try readUInt32(data, at: base + 8)
            guard offset >= tableEnd, offset % 4 == 0, size >= 4, offset <= data.count - size else {
                throw MetadataScrubber.Failure.cannotScrub
            }
            let paddedEnd = min(data.count, (offset + size + 3) & ~3)
            // Any alignment padding bytes after the tag must be zero.
            if paddedEnd > offset + size {
                guard data[(offset + size)..<paddedEnd].allSatisfy({ $0 == 0 }) else {
                    throw MetadataScrubber.Failure.cannotScrub
                }
            }
            tags.append(TagEntry(signature: sig, offset: offset, size: size))
            intervals.append((start: offset, end: paddedEnd, exactEnd: offset + size))
        }

        // Verify no partial tag overlaps and no unreferenced gap/tail bytes hiding arbitrary payloads.
        let uniqueIntervals = intervals.sorted { ($0.start, $0.exactEnd) < ($1.start, $1.exactEnd) }
        var cursor = tableEnd
        var prev: (start: Int, end: Int, exactEnd: Int)?
        for cur in uniqueIntervals {
            if let p = prev {
                if cur.start == p.start && cur.exactEnd == p.exactEnd {
                    continue // Shared identical tag data (e.g. rTRC/gTRC/bTRC) is valid.
                }
                guard cur.start >= p.end else { throw MetadataScrubber.Failure.cannotScrub }
            }
            // Reject any unreferenced gap between tableEnd / previous tag and next tag.
            guard cur.start == cursor else { throw MetadataScrubber.Failure.cannotScrub }
            cursor = cur.end
            prev = cur
        }
        // Reject trailing unreferenced bytes after the final tag (at most 3 zero bytes if profile isn't padded).
        guard cursor == data.count else { throw MetadataScrubber.Failure.cannotScrub }

        return ParsedProfile(colorSpace: colorSpace, tags: tags)
    }

    // MARK: Minimal synthetic tags

    private static func genericDescription(for colorSpace: String) -> String {
        switch colorSpace {
        case "GRAY": return "Gray"
        case "CMYK": return "CMYK"
        default: return "RGB"
        }
    }

    private static func syntheticDescTag(colorSpace: String, majorVersion: UInt8) -> Data {
        let text = genericDescription(for: colorSpace)
        if majorVersion >= 4 {
            return mlucTag(text)
        }
        // ICC v2 'desc' (textDescriptionType): 'desc' + 4 zero + asciiCount (incl NUL) + ascii + NUL +
        // unicodeLang(4) + unicodeCount(4) + scriptCode(2) + macCount(1) + macName(67)
        let ascii = Array(text.utf8) + [0]
        var d = Data("desc".utf8)
        d.append(Data(repeating: 0, count: 4))
        d.append(uint32(ascii.count))
        d.append(contentsOf: ascii)
        d.append(Data(repeating: 0, count: 4 + 4 + 2 + 1 + 67))
        return d
    }

    private static func syntheticCprtTag(majorVersion: UInt8) -> Data {
        if majorVersion >= 4 {
            return mlucTag("none")
        }
        // ICC v2 'text' (textType): 'text' + 4 zero + ASCII + NUL
        var d = Data("text".utf8)
        d.append(Data(repeating: 0, count: 4))
        d.append(contentsOf: "none".utf8)
        d.append(0)
        return d
    }

    private static func mlucTag(_ text: String) -> Data {
        // ICC v4 'mluc' (multiLocalizedUnicodeType) with 1 enUS UTF-16BE record.
        let utf16 = text.utf16.flatMap { [UInt8($0 >> 8), UInt8($0 & 0xFF)] }
        var d = Data("mluc".utf8)
        d.append(Data(repeating: 0, count: 4))
        d.append(uint32(1))    // record count
        d.append(uint32(12))   // record size
        d.append(contentsOf: "enUS".utf8)
        d.append(uint32(utf16.count))
        d.append(uint32(28))   // offset from start of tag
        d.append(contentsOf: utf16)
        return d
    }

    private static func readUInt32(_ data: Data, at offset: Int) throws -> Int {
        guard offset >= 0, offset <= data.count - 4 else { throw MetadataScrubber.Failure.cannotScrub }
        let v = UInt64(data[offset]) << 24 | UInt64(data[offset + 1]) << 16 |
            UInt64(data[offset + 2]) << 8 | UInt64(data[offset + 3])
        guard let i = Int(exactly: v) else { throw MetadataScrubber.Failure.cannotScrub }
        return i
    }

    private static func uint32(_ value: Int) -> Data {
        Data([
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF),
        ])
    }
}
