import Foundation

/// Rebuilds the single-photo HEIC layout used by ImageIO and iPhone cameras.
/// Copies only the primary image and its coded tiles into new boxes. ImageIO's
/// source-based encoder can allocate a decoded surface for the entire photo.
enum HEICRewriter {
    private static let invalid = MetadataScrubber.Failure.cannotScrub
    private static let sourceLimit = SenderLimits.maxFileBytes

    static func rewrite(_ input: URL, to output: URL) throws {
        let handle = try FileHandle(forReadingFrom: input)
        defer { try? handle.close() }
        guard try handle.seekToEnd() <= sourceLimit else { throw invalid }
        let bytes = try Data(contentsOf: input, options: .alwaysMapped)
        let top = try boxes(bytes, in: bytes.indices)
        let meta = try unique("meta", in: top)
        guard meta.payload.count <= 2 * 1024 * 1024, try number(bytes, meta.payload.lowerBound, 4) == 0 else { throw invalid }
        let children = try boxes(bytes, in: meta.payload.dropFirst(4))
        let primary = try primaryID(bytes, box: unique("pitm", in: children))
        let types = try itemTypes(bytes, box: unique("iinf", in: children))
        let tiles = try gridTiles(bytes, children: children, primary: primary)
        guard let type = types[primary],
              (type == "hvc1" && tiles.isEmpty) ||
                (type == "grid" && !tiles.isEmpty && tiles.allSatisfy({ types[$0] == "hvc1" })),
              !tiles.contains(primary) else { throw invalid }

        let retained = [primary] + Array(Set(tiles)).sorted()
        let locations = try locations(bytes, box: unique("iloc", in: children),
                                      media: top.filter { $0.type == "mdat" }.map(\.payload),
                                      inline: optional("idat", in: children)?.payload)
        // An image item and an excluded metadata item must not alias each other's bytes.
        let retainedIDs = Set(retained)
        let allExtents = locations.flatMap { id, ranges in
            ranges.map { (range: $0, retained: retainedIDs.contains(id)) }
        }.sorted { $0.range.lowerBound < $1.range.lowerBound }
        var allEnd = 0
        var retainedEnd = 0
        for extent in allExtents {
            guard extent.range.lowerBound >= (extent.retained ? allEnd : retainedEnd) else { throw invalid }
            allEnd = max(allEnd, extent.range.upperBound)
            if extent.retained { retainedEnd = extent.range.upperBound }
        }
        let props = try properties(bytes, box: unique("iprp", in: children), retained: retained)
        let configuration = props.lengthField
        var itemRanges: [[Range<Int>]] = []
        var itemSizes: [Int] = []
        var unitsRemaining = 16_384
        for id in retained {
            try Task.checkCancellation()
            guard let ranges = locations[id], !ranges.isEmpty else { throw invalid }
            let kept: [Range<Int>]
            if types[id] == "grid" {
                guard ranges.count == 1, let range = ranges.first, range.count == 8 || range.count == 12,
                      bytes[range.lowerBound] == 0,
                      bytes[range.lowerBound + 1] == (range.count == 8 ? 0 : 1) else { throw invalid }
                let rows = Int(bytes[range.lowerBound + 2]) + 1
                let columns = Int(bytes[range.lowerBound + 3]) + 1
                guard rows * columns == tiles.count else { throw invalid }
                kept = [range]
            } else {
                guard let lengthField = configuration[id], ranges.count == 1, let range = ranges.first else { throw invalid }
                kept = try codedUnits(bytes, in: range, lengthField: lengthField, remaining: &unitsRemaining)
            }
            itemRanges.append(kept)
            itemSizes.append(kept.reduce(0) { $0 + $1.count })
        }

        let brand = props.highBitDepth ? "heix" : "heic"
        let ftyp = box("ftyp", Data("\(brand)\0\0\0\0mif1\(brand)".utf8))
        let hdlr = box("hdlr", Data(repeating: 0, count: 8) + Data("pict".utf8) + Data(repeating: 0, count: 13))
        let pitm = box("pitm", integer(0, 4) + integer(primary, 2))
        var iinf = integer(0, 4) + integer(retained.count, 2)
        for id in retained {
            guard let type = types[id] else { throw invalid }
            let flags = id == primary ? 0x02000000 : 0x02000001
            iinf += box("infe", integer(flags, 4) + integer(id, 2) + integer(0, 2) + Data(type.utf8) + Data([0]))
        }
        var header = Data(repeating: 0, count: 4) + hdlr + pitm + box("iinf", iinf) + props.box
        if !tiles.isEmpty {
            let links = integer(primary, 2) + integer(tiles.count, 2) + tiles.reduce(into: Data()) { $0 += integer($1, 2) }
            header += box("iref", integer(0, 4) + box("dimg", links))
        }
        // iloc version 0 with 32-bit absolute offsets and one extent per item.
        var iloc = integer(0, 4) + Data([0x44, 0]) + integer(retained.count, 2)
        var offset = ftyp.count + 8 + header.count + 8 + iloc.count + 14 * retained.count + 8
        for (id, length) in zip(retained, itemSizes) {
            guard length > 0, offset + length <= sourceLimit else { throw invalid }
            iloc += integer(id, 2) + integer(0, 2) + integer(1, 2) + integer(offset, 4) + integer(length, 4)
            offset += length
        }
        header += box("iloc", iloc)
        let prefix = ftyp + box("meta", header) + integer(8 + itemSizes.reduce(0, +), 4) + Data("mdat".utf8)
        guard FileManager.default.createFile(atPath: output.path, contents: nil, attributes: [.posixPermissions: 0o600])
        else { throw invalid }
        let destination = try FileHandle(forWritingTo: output)
        defer { try? destination.close() }
        try destination.write(contentsOf: prefix)
        for ranges in itemRanges {
            for range in ranges {
                var cursor = range.lowerBound
                while cursor < range.upperBound {
                    try Task.checkCancellation()
                    let end = min(cursor + 64 * 1024, range.upperBound)
                    try destination.write(contentsOf: bytes[cursor..<end])
                    cursor = end
                }
            }
        }
        try destination.close()
    }

    private struct Box {
        let type: String
        let payload: Range<Int>
    }

    private static func boxes(_ data: Data, in range: Range<Int>) throws -> [Box] {
        var offset = range.lowerBound
        var result: [Box] = []
        while offset < range.upperBound {
            guard range.upperBound - offset >= 8, result.count < 8192 else { throw invalid }
            let shortSize = try number(data, offset, 4)
            let headerSize = shortSize == 1 ? 16 : 8
            guard range.upperBound - offset >= headerSize else { throw invalid }
            let length = shortSize == 0 ? range.upperBound - offset :
                shortSize == 1 ? try number(data, offset + 8, 8) : shortSize
            guard length >= headerSize, length <= range.upperBound - offset else { throw invalid }
            let type = String(decoding: data[(offset + 4)..<(offset + 8)], as: UTF8.self)
            result.append(Box(type: type, payload: (offset + headerSize)..<(offset + length)))
            offset += length
        }
        return result
    }

    private static func optional(_ type: String, in boxes: [Box]) throws -> Box? {
        let matches = boxes.filter { $0.type == type }
        guard matches.count <= 1 else { throw invalid }
        return matches.first
    }

    private static func unique(_ type: String, in boxes: [Box]) throws -> Box {
        guard let box = try optional(type, in: boxes) else { throw invalid }
        return box
    }

    private struct Reader {
        let data: Data
        let range: Range<Int>
        var offset: Int

        init(_ data: Data, _ range: Range<Int>) {
            self.data = data
            self.range = range
            offset = range.lowerBound
        }

        mutating func take(_ size: Int) throws -> Int {
            guard size <= range.upperBound - offset else { throw invalid }
            defer { offset += size }
            return try number(data, offset, size)
        }
    }

    private static func number(_ bytes: Data, _ offset: Int, _ size: Int) throws -> Int {
        guard offset >= 0, size >= 0, size <= 8, offset <= bytes.count - size else { throw invalid }
        var value: UInt64 = 0
        for i in offset..<(offset + size) { value = (value << 8) | UInt64(bytes[i]) }
        guard let result = Int(exactly: value) else { throw invalid }
        return result
    }

    private static func integer(_ value: Int, _ size: Int) -> Data {
        Data((0..<size).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
    }

    private static func box(_ type: String, _ contents: Data) -> Data {
        integer(contents.count + 8, 4) + Data(type.utf8) + contents
    }

    private static func primaryID(_ data: Data, box: Box) throws -> Int {
        var reader = Reader(data, box.payload)
        guard try reader.take(4) == 0, box.payload.count == 6 else { throw invalid }
        return try reader.take(2)
    }

    private static func itemTypes(_ data: Data, box: Box) throws -> [Int: String] {
        var reader = Reader(data, box.payload)
        let version = try reader.take(4)
        guard version == 0 || version == 0x01000000 else { throw invalid }
        let expected = try reader.take(version == 0 ? 2 : 4)
        let entries = try boxes(data, in: reader.offset..<box.payload.upperBound)
        guard entries.count == expected else { throw invalid }
        var types: [Int: String] = [:]
        for entry in entries {
            var item = Reader(data, entry.payload)
            guard entry.type == "infe", try item.take(4) >> 24 == 2 else { throw invalid }
            let id = try item.take(2)
            let protection = try item.take(2)
            _ = try item.take(4)
            let type = String(decoding: data[(item.offset - 4)..<item.offset], as: UTF8.self)
            guard types[id] == nil else { throw invalid }
            types[id] = protection == 0 ? type : ""
        }
        return types
    }

    private static func gridTiles(_ data: Data, children: [Box], primary: Int) throws -> [Int] {
        guard let refs = try optional("iref", in: children) else { return [] }
        var reader = Reader(data, refs.payload)
        guard try reader.take(4) == 0 else { throw invalid }
        var tiles: [Int] = []
        for entry in try boxes(data, in: reader.offset..<refs.payload.upperBound) where entry.type == "dimg" {
            var link = Reader(data, entry.payload)
            guard try link.take(2) == primary else { continue }
            let count = try link.take(2)
            guard tiles.isEmpty, count > 0, count <= 4096, entry.payload.count == 4 + 2 * count else { throw invalid }
            tiles = try (0..<count).map { _ in try link.take(2) }
        }
        return tiles
    }

    private static func locations(_ data: Data, box: Box, media: [Range<Int>],
                                  inline: Range<Int>?) throws -> [Int: [Range<Int>]] {
        var reader = Reader(data, box.payload)
        let version = try reader.take(4) >> 24
        guard version == 0 || version == 1 else { throw invalid }
        let sizes = try reader.take(2)
        let offsetSize = (sizes >> 12) & 15, lengthSize = (sizes >> 8) & 15
        let baseSize = (sizes >> 4) & 15, indexSize = sizes & 15
        guard [offsetSize, lengthSize, baseSize, indexSize].allSatisfy({ $0 <= 8 }),
              lengthSize > 0, indexSize == 0 else { throw invalid }
        let count = try reader.take(2)
        guard count <= 8192 else { throw invalid }
        var result: [Int: [Range<Int>]] = [:]
        for _ in 0..<count {
            let id = try reader.take(2)
            let method = version == 1 ? try reader.take(2) : 0
            let reference = try reader.take(2)
            let base = try reader.take(baseSize)
            let count = try reader.take(2)
            guard result[id] == nil, count <= 16, reference == 0, method <= 1, base <= data.count
            else { throw invalid }
            var ranges: [Range<Int>] = []
            for _ in 0..<count {
                let relative = try reader.take(offsetSize)
                let length = try reader.take(lengthSize)
                guard relative <= data.count - base else { throw invalid }
                let start = base + relative
                let bounds = method == 0 ? media.first { $0.contains(start) } : inline
                guard let bounds else { throw invalid }
                let absolute = method == 0 ? start : bounds.lowerBound + start
                guard bounds.contains(absolute), length > 0, length <= bounds.upperBound - absolute else { throw invalid }
                ranges.append(absolute..<(absolute + length))
            }
            result[id] = ranges
        }
        guard reader.offset == box.payload.upperBound else { throw invalid }
        return result
    }

    private static func properties(_ data: Data, box input: Box,
                                   retained: [Int]) throws -> (box: Data, lengthField: [Int: Int], highBitDepth: Bool) {
        let nested = try boxes(data, in: input.payload)
        let properties = try boxes(data, in: unique("ipco", in: nested).payload)
        let table = try unique("ipma", in: nested)
        var reader = Reader(data, table.payload)
        let flags = try reader.take(4)
        guard flags == 0 || flags == 1 else { throw invalid }
        let wide = flags == 1
        let count = try reader.take(4)
        guard count <= 8192 else { throw invalid }
        let allowed: Set<String> = ["hvcC", "ispe", "pixi", "colr", "irot", "imir", "clap", "pasp", "clli", "mdcv"]
        var safeProperties = Data()
        var newIndex: [Int: Int] = [:]
        var lengths: [Int: Int] = [:]
        var highBitDepth = false
        var associations: [Int: Data] = [:]
        let retainedIDs = Set(retained)
        for _ in 0..<count {
            let id = try reader.take(2)
            let num = try reader.take(1)
            var entries = Data()
            for _ in 0..<num {
                let flags = try reader.take(wide ? 2 : 1)
                let essential = flags & (wide ? 0x8000 : 0x80) != 0
                let index = flags & (wide ? 0x7fff : 0x7f)
                guard retainedIDs.contains(id), index > 0 else { continue }
                guard index <= properties.count else { throw invalid }
                let property = properties[index - 1]
                guard allowed.contains(property.type) else {
                    if essential { throw invalid }
                    continue
                }
                if property.type == "hvcC" {
                    guard lengths[id] == nil else { throw invalid }
                    lengths[id] = try decoderLength(data, in: property.payload)
                    highBitDepth = highBitDepth || data[property.payload.lowerBound + 17] & 7 != 0
                }
                let safeIndex: Int
                if let existing = newIndex[index] {
                    safeIndex = existing
                } else {
                    safeIndex = newIndex.count + 1
                    guard safeIndex <= 32767, property.payload.count <= 128 * 1024 else { throw invalid }
                    let safePayload = try sanitizedPropertyPayload(data, property)
                    newIndex[index] = safeIndex
                    safeProperties += box(property.type, safePayload)
                }
                entries += integer((essential ? 0x8000 : 0) | safeIndex, 2)
            }
            if retainedIDs.contains(id) {
                guard associations[id] == nil else { throw invalid }
                associations[id] = integer(id, 2) + integer(entries.count / 2, 1) + entries
            }
        }
        guard reader.offset == table.payload.upperBound, associations.count == retained.count else { throw invalid }
        var ipma = integer(1, 4) + integer(retained.count, 4)
        for id in retained {
            guard let entry = associations[id] else { throw invalid }
            ipma += entry
        }
        return (box("iprp", box("ipco", safeProperties) + box("ipma", ipma)), lengths, highBitDepth)
    }

    private static func sanitizedPropertyPayload(_ data: Data, _ property: Box) throws -> Data {
        let size = property.payload.count
        let start = property.payload.lowerBound
        let fixedSizes = ["irot": 1, "imir": 1, "ispe": 12, "pasp": 8, "clap": 32, "clli": 4, "mdcv": 24]
        if let expected = fixedSizes[property.type] {
            guard size == expected else { throw invalid }
        } else if property.type == "pixi" {
            guard size >= 5, size == 5 + Int(data[start + 4]) else { throw invalid }
        } else if property.type == "colr" {
            guard size >= 4 else { throw invalid }
            let type = String(decoding: data[start..<(start + 4)], as: UTF8.self)
            if type == "nclx" {
                // 7 bytes: colour_primaries(2) + transfer_characteristics(2) + matrix_coefficients(2) + full_range_flag(1 bit) + 7 reserved zero bits.
                guard size == 11, (data[start + 10] & 0x7F) == 0 else { throw invalid }
                return Data(data[property.payload])
            } else {
                guard type == "rICC" || type == "prof" else { throw invalid }
                let icc = Data(data[(start + 4)..<property.payload.upperBound])
                let cleanICC = try ICCSanitizer.sanitize(icc)
                return Data(type.utf8) + cleanICC
            }
        }
        return Data(data[property.payload])
    }

    /// Inspects every `colr` box in an HEIC file without decoding pixels and verifies that
    /// `nclx` boxes are well-formed and every `rICC`/`prof` ICC profile is canonical or sanitized.
    static func hasCleanColorProfiles(at url: URL) -> Bool {
        do {
            let bytes = try Data(contentsOf: url, options: .mappedIfSafe)
            let top = try boxes(bytes, in: bytes.indices)
            let meta = try unique("meta", in: top)
            guard meta.payload.count >= 4, try number(bytes, meta.payload.lowerBound, 4) == 0 else { return false }
            let children = try boxes(bytes, in: meta.payload.dropFirst(4))
            guard let iprp = try optional("iprp", in: children) else { return true }
            let nested = try boxes(bytes, in: iprp.payload)
            let ipco = try unique("ipco", in: nested)
            let props = try boxes(bytes, in: ipco.payload)
            for prop in props where prop.type == "colr" {
                let size = prop.payload.count
                let start = prop.payload.lowerBound
                guard size >= 4 else { return false }
                let type = String(decoding: bytes[start..<(start + 4)], as: UTF8.self)
                if type == "nclx" {
                    guard size == 11, (bytes[start + 10] & 0x7F) == 0 else { return false }
                } else if type == "rICC" || type == "prof" {
                    let icc = Data(bytes[(start + 4)..<prop.payload.upperBound])
                    guard ICCSanitizer.isClean(icc) else { return false }
                } else {
                    return false
                }
            }
            return true
        } catch {
            return false
        }
    }

    static func validateHEVCConfiguration(_ data: Data) throws -> Int {
        try decoderLength(data, in: data.indices)
    }

    private static func decoderLength(_ data: Data, in range: Range<Int>) throws -> Int {
        guard range.count >= 23 else { throw invalid }
        var reader = Reader(data, range.dropFirst(21))
        let length = (try reader.take(1) & 3) + 1
        let arrays = try reader.take(1)
        for _ in 0..<arrays {
            let type = try reader.take(1) & 63
            guard (32...34).contains(type) else { throw invalid }
            let count = try reader.take(2)
            for _ in 0..<count {
                let size = try reader.take(2)
                guard size >= 2, size <= range.upperBound - reader.offset,
                      (data[reader.offset] >> 1) & 63 == type else { throw invalid }
                reader.offset += size
            }
        }
        guard reader.offset == range.upperBound else { throw invalid }
        return length
    }

    private static func codedUnits(_ data: Data, in range: Range<Int>, lengthField: Int,
                                   remaining: inout Int) throws -> [Range<Int>] {
        var reader = Reader(data, range)
        var result: [Range<Int>] = []
        var hasPixels = false
        while reader.offset < range.upperBound {
            guard remaining > 0 else { throw invalid }
            remaining -= 1
            let start = reader.offset
            let size = try reader.take(lengthField)
            guard size >= 2, size <= range.upperBound - reader.offset else { throw invalid }
            let type = (data[reader.offset] >> 1) & 63
            reader.offset += size
            // Copy coded slices and decoder parameters. SEI units can carry private user data.
            if type <= 34 { result.append(start..<reader.offset) }
            if type <= 31 { hasPixels = true }
        }
        guard hasPixels else { throw invalid }
        return result
    }
}
