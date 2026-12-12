@preconcurrency import AVFoundation
import Foundation
import ImageIO
import UniformTypeIdentifiers

public enum MetadataScrubber {
    public enum Status: Equatable, Sendable {
        case removed, removedWithPhotoEffects, removedFromMedia, unsupported, kept
    }

    public enum Failure: Error {
        case cannotScrub
        case cannotScrubLargePhoto
    }

    /// Writes a sanitized file into a job's private scratch directory. A nil result means this
    /// file type has no scrubber. Errors for recognized media must never fall back to the original.
    struct Scrubbed {
        let url: URL
        let photoEffectsRemoved: Bool
        let isMediaContainer: Bool
    }

    /// Reports whether `input` requires metadata scrubbing before sealing. Throws `Failure.cannotScrub`
    /// for recognized media formats that have no scrubber, and returns `false` for non-media files so
    /// callers can seal them directly without staging a plaintext copy.
    public static func needsScrubbing(_ input: URL, type: UTType?) throws -> Bool {
        let options = [kCGImageSourceShouldCache: false, kCGImageSourceShouldCacheImmediately: false] as CFDictionary
        let source = CGImageSourceCreateWithURL(input as CFURL, options)
        let destinationTypes = CGImageDestinationCopyTypeIdentifiers() as? [String] ?? []
        if let source, let identifier = CGImageSourceGetType(source),
           UTType(identifier as String)?.conforms(to: .image) == true {
            guard destinationTypes.contains(identifier as String) else { throw Failure.cannotScrub }
            return true
        }
        let ext = input.pathExtension.lowercased()
        let declaredTypes = [type, UTType(filenameExtension: ext)].compactMap { $0 }
        if try detectMediaType(input, ext: ext, type: type) != nil {
            return true
        }
        if declaredTypes.contains(where: { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) }) {
            throw Failure.cannotScrub
        }
        return false
    }

    /// The content decides first: the container signature is sniffed whatever the name or declared type says,
    /// so a renamed video (`.bin`, no extension) is still scrubbed and a known-unscrubbable container under a
    /// movie name is refused. The name and declared type only matter when the sniff finds no signature
    /// (AVFoundation then gets the hint and fails closed if it cannot read the file).
    private static func detectMediaType(_ input: URL, ext: String, type: UTType?) throws -> AVFileType? {
        if let sniffed = try sniffVideoOrRejectMedia(input) {
            // A generic ISO brand (isom, mp42, ...) is used for audio too: an audio name or type keeps it audio.
            if sniffed == .mp4, ext == "m4a" || type?.conforms(to: .audio) == true { return .m4a }
            return sniffed
        }
        switch ext {
        case "mov": return .mov
        case "mp4": return .mp4
        case "m4v": return .m4v
        case "m4a": return .m4a
        default:
            switch type {
            case .quickTimeMovie: return .mov
            case .mpeg4Movie: return .mp4
            case UTType(AVFileType.m4v.rawValue): return .m4v
            case .mpeg4Audio, UTType(AVFileType.m4a.rawValue): return .m4a
            default: return nil
            }
        }
    }

    static func scrub(_ input: URL, type: UTType?, into directory: URL) async throws -> Scrubbed? {
        let options = [kCGImageSourceShouldCache: false, kCGImageSourceShouldCacheImmediately: false] as CFDictionary
        let source = CGImageSourceCreateWithURL(input as CFURL, options)
        let destinationTypes = CGImageDestinationCopyTypeIdentifiers() as? [String] ?? []
        if let source, let identifier = CGImageSourceGetType(source),
           UTType(identifier as String)?.conforms(to: .image) == true {
            guard destinationTypes.contains(identifier as String) else { throw Failure.cannotScrub }
            let output = directory.appendingPathComponent("scrubbed").appendingPathExtension(input.pathExtension)
            try scrubImage(source, input: input, type: identifier, output: output)
            let effects = imageEntries(source).contains { !($0[kCGImagePropertyAuxiliaryData] as? [Any] ?? []).isEmpty }
            try protect(output)
            return Scrubbed(url: output, photoEffectsRemoved: effects, isMediaContainer: false)
        }

        let ext = input.pathExtension.lowercased()
        let declaredTypes = [type, UTType(filenameExtension: ext)].compactMap { $0 }
        let fileType = try detectMediaType(input, ext: ext, type: type)
        if let fileType {
            let outputExtension: String
            switch fileType {
            case .mov: outputExtension = "mov"
            case .m4v: outputExtension = "m4v"
            case .m4a: outputExtension = "m4a"
            default: outputExtension = "mp4"
            }
            let output = directory.appendingPathComponent("scrubbed").appendingPathExtension(outputExtension)
            try await scrubVideo(input, type: fileType, output: output)
            try protect(output)
            return Scrubbed(url: output, photoEffectsRemoved: false, isMediaContainer: true)
        }
        if declaredTypes.contains(where: { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) }) {
            throw Failure.cannotScrub
        }
        return nil
    }

    /// Sniffs container magic unconditionally when ImageIO did not recognize an image.
    /// Skips leading QuickTime/ISOBMFF `free`, `skip`, `wide`, and `pnot` atoms before checking
    /// `ftyp`, `moov`, or `mdat`, and handles `M4A ` audio brands consistently with `.m4a`.
    private static func sniffVideoOrRejectMedia(_ input: URL) throws -> AVFileType? {
        let file = try FileHandle(forReadingFrom: input)
        defer { try? file.close() }
        let fileSize = try file.seekToEnd()
        try file.seek(toOffset: 0)
        let prefix = try file.read(upToCount: 256) ?? Data()
        let unsupportedSignatures: [[UInt8]] = [
            [0xff, 0xd8], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
            [0x49, 0x49, 0x2a, 0], [0x4d, 0x4d, 0, 0x2a],
            [0x1a, 0x45, 0xdf, 0xa3], // Matroska
            [0x46, 0x4c, 0x56, 1], // FLV
            [0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11], // ASF / WMV
            [0, 0, 1, 0xba], // MPEG-PS
            Array("OggS".utf8),
        ]
        let isMPEGTransportStream = prefix.count > 188 && prefix[0] == 0x47 && prefix[188] == 0x47
        if unsupportedSignatures.contains(where: { prefix.starts(with: $0) }) ||
            prefix.starts(with: "GIF".utf8) || isMPEGTransportStream {
            throw Failure.cannotScrub
        }
        if prefix.starts(with: "RIFF".utf8), prefix.count >= 12,
           ["AVI ", "AVIX", "WEBP"].contains(String(decoding: prefix[8..<12], as: UTF8.self)) {
            throw Failure.cannotScrub
        }

        // Walk top-level QuickTime / ISOBMFF boxes, skipping leading free/skip/wide/pnot atoms.
        var offset: UInt64 = 0
        for _ in 0..<32 {
            guard offset + 8 <= fileSize else { return nil }
            try file.seek(toOffset: offset)
            guard let header = try file.read(upToCount: 8), header.count == 8 else { return nil }
            let size32 = UInt64(header[0]) << 24 | UInt64(header[1]) << 16 | UInt64(header[2]) << 8 | UInt64(header[3])
            let atom = String(decoding: header[4..<8], as: UTF8.self)
            let headerSize: UInt64
            let boxLength: UInt64
            if size32 == 1 {
                guard offset + 16 <= fileSize, let ext = try file.read(upToCount: 8), ext.count == 8 else { return nil }
                headerSize = 16
                boxLength = ext.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            } else if size32 == 0 {
                headerSize = 8
                boxLength = fileSize - offset
            } else {
                headerSize = 8
                boxLength = size32
            }
            guard boxLength >= headerSize, boxLength <= fileSize - offset else { return nil }
            switch atom {
            case "free", "skip", "wide", "pnot":
                offset += boxLength
                continue
            case "moov", "mdat":
                return .mov
            case "ftyp":
                guard boxLength >= headerSize + 4 else { return nil }
                try file.seek(toOffset: offset + headerSize)
                guard let majorBytes = try file.read(upToCount: 4), majorBytes.count == 4 else { return nil }
                let major = String(decoding: majorBytes, as: UTF8.self)
                let imageBrands: Set<String> = ["heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs",
                                                "mif1", "mif2", "msf1", "avif", "avis"]
                if imageBrands.contains(major) { throw Failure.cannotScrub }
                if major == "qt  " { return .mov }
                if major == "M4V " { return .m4v }
                if major == "M4A " || major == "M4B " { return .m4a }
                return .mp4
            default:
                return nil
            }
        }
        return nil
    }

    private static func protect(_ url: URL) throws {
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete,
                                               .posixPermissions: 0o600], ofItemAtPath: url.path)
        #endif
    }

    private static func scrubImage(_ source: CGImageSource, input: URL, type: CFString, output: URL) throws {
        let count = CGImageSourceGetCount(source)
        guard count > 0 else { throw Failure.cannotScrub }
        if type as String == UTType.heic.identifier {
            var remainingPixels = 16_000_000.0
            for index in 0..<count {
                let info = properties(source, index)
                guard let width = info[kCGImagePropertyPixelWidth] as? Double, width.isFinite, width > 0,
                      let height = info[kCGImagePropertyPixelHeight] as? Double, height.isFinite, height > 0
                else { throw Failure.cannotScrub }
                remainingPixels -= width * height
                if remainingPixels < 0 { break }
            }
            if remainingPixels < 0 {
                do {
                    guard count == 1 else { throw Failure.cannotScrubLargePhoto }
                    try HEICRewriter.rewrite(input, to: output)
                    guard validImage(at: output, matching: source, rebuiltHEIC: true)
                    else { throw Failure.cannotScrubLargePhoto }
                    return
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    try? FileManager.default.removeItem(at: output)
                    throw Failure.cannotScrubLargePhoto
                }
            }
        }
        // Use ImageIO's fresh-container path for smaller HEIC files and for JPEG.
        // PNG always uses the pixel encoder because copying its source can leave
        // the tail of an iTXt packet on disk.
        if [UTType.heic.identifier, UTType.jpeg.identifier].contains(type as String),
           rewriteFromSource(source, type: type, count: count, output: output) {
            if type as String == UTType.jpeg.identifier {
                try? sanitizeJPEGICCIfNeeded(at: output)
            }
            if validImage(at: output, matching: source) {
                return
            }
        }
        try? FileManager.default.removeItem(at: output)

        // ImageIO cannot copy every format without recompression. Encode pixels at high
        // quality in the same format, with their color space and safe display properties.
        // Source auxiliary dictionaries can contain private metadata and aren't copied here.
        guard let destination = CGImageDestinationCreateWithURL(output as CFURL, type, count, nil) else {
            throw Failure.cannotScrub
        }
        CGImageDestinationSetProperties(destination, displayOptions(properties(source, nil)) as CFDictionary)
        #if os(iOS)
        // The encoder may retain previous frames. Bound the total decoded pixels in
        // the fallback as well as avoiding images decoded eagerly on the copy path.
        var pixelBudget = 16_000_000.0
        #endif
        for index in 0..<count {
            try autoreleasepool {
                try Task.checkCancellation()
                let info = properties(source, index)
                #if os(iOS)
                let width = info[kCGImagePropertyPixelWidth] as? Double ?? 0
                let height = info[kCGImagePropertyPixelHeight] as? Double ?? 0
                pixelBudget -= width * height
                guard width > 0, height > 0, pixelBudget >= 0 else { throw Failure.cannotScrub }
                #endif
                guard var image = CGImageSourceCreateImageAtIndex(source, index, nil) else {
                    throw Failure.cannotScrub
                }
                if let icc = image.colorSpace?.copyICCData() as Data?, !ICCSanitizer.isClean(icc) {
                    let cleanICC = try ICCSanitizer.sanitize(icc)
                    guard let cleanSpace = CGColorSpace(iccData: cleanICC as CFData),
                          let retagged = image.copy(colorSpace: cleanSpace) else {
                        throw Failure.cannotScrub
                    }
                    image = retagged
                }
                var options = displayOptions(info)
                options[kCGImageDestinationLossyCompressionQuality] = 0.98
                options[kCGImageDestinationEmbedThumbnail] = false
                CGImageDestinationAddImage(destination, image, options as CFDictionary)
            }
        }
        guard CGImageDestinationFinalize(destination), validImage(at: output, matching: source) else {
            throw Failure.cannotScrub
        }
    }

    private static func rewriteFromSource(_ source: CGImageSource, type: CFString, count: Int, output: URL) -> Bool {
        guard let destination = CGImageDestinationCreateWithURL(output as CFURL, type, count, nil) else { return false }
        let removed = [kCGImagePropertyTIFFDictionary, kCGImagePropertyExifDictionary, kCGImagePropertyExifAuxDictionary,
                       kCGImagePropertyIPTCDictionary, kCGImagePropertyGPSDictionary, kCGImagePropertyMakerAppleDictionary]
        for index in 0..<count {
            var options = displayOptions(properties(source, index))
            for key in removed { options[key] = kCFNull }
            options[kCGImageDestinationMetadata] = CGImageMetadataCreateMutable()
            options[kCGImageMetadataShouldExcludeXMP] = true
            options[kCGImageMetadataShouldExcludeGPS] = true
            options[kCGImageDestinationEmbedThumbnail] = false
            options[kCGImageDestinationPreserveGainMap] = false
            CGImageDestinationAddImageFromSource(destination, source, index, options as CFDictionary)
        }
        return CGImageDestinationFinalize(destination)
    }

    private static func properties(_ source: CGImageSource, _ index: Int?) -> [CFString: Any] {
        let info = index.map { CGImageSourceCopyPropertiesAtIndex(source, $0, nil) }
            ?? CGImageSourceCopyProperties(source, nil)
        return info as? [CFString: Any] ?? [:]
    }

    private static func displayOptions(_ info: [CFString: Any]) -> [CFString: Any] {
        var options: [CFString: Any] = [:]
        options[kCGImagePropertyOrientation] = info[kCGImagePropertyOrientation]
        let animationKeys: [(CFString, [CFString])] = [
            (kCGImagePropertyGIFDictionary, [kCGImagePropertyGIFLoopCount, kCGImagePropertyGIFDelayTime,
                                             kCGImagePropertyGIFUnclampedDelayTime]),
            (kCGImagePropertyPNGDictionary, [kCGImagePropertyAPNGLoopCount, kCGImagePropertyAPNGDelayTime,
                                             kCGImagePropertyAPNGUnclampedDelayTime]),
            (kCGImagePropertyHEICSDictionary, [kCGImagePropertyHEICSLoopCount, kCGImagePropertyHEICSDelayTime,
                                               kCGImagePropertyHEICSUnclampedDelayTime]),
        ]
        for (dictionary, keys) in animationKeys {
            if let values = info[dictionary] as? [CFString: Any] {
                options[dictionary] = values.filter { keys.contains($0.key) }
            }
        }
        return options
    }

    private static func validImage(at url: URL, matching original: CGImageSource, rebuiltHEIC: Bool = false) -> Bool {
        guard let output = CGImageSourceCreateWithURL(url as CFURL, nil),
              CGImageSourceGetCount(output) == CGImageSourceGetCount(original) else { return false }
        let outputType = CGImageSourceGetType(output) as String?
        if outputType == UTType.jpeg.identifier,
           !hasSafeJPEGHeaders(url) { return false }
        if outputType == UTType.heic.identifier,
           !HEICRewriter.hasCleanColorProfiles(at: url) { return false }
        return (0..<CGImageSourceGetCount(output)).allSatisfy { index in
            let before = properties(original, index)
            let after = properties(output, index)
            for key in [kCGImagePropertyPixelWidth, kCGImagePropertyPixelHeight] {
                guard let value = before[key] as? Int, value == after[key] as? Int else { return false }
            }
            let orientation = before[kCGImagePropertyOrientation] as? Int ?? 1
            guard orientation == (after[kCGImagePropertyOrientation] as? Int ?? 1) else { return false }
            if outputType == UTType.heic.identifier,
               let beforeName = before[kCGImagePropertyProfileName] as? String,
               ICCSanitizer.canonicalProfileNames.contains(beforeName),
               beforeName != after[kCGImagePropertyProfileName] as? String {
                return false
            }
            if outputType != UTType.jpeg.identifier && outputType != UTType.heic.identifier {
                if let img = CGImageSourceCreateImageAtIndex(output, index, nil),
                   let icc = img.colorSpace?.copyICCData() as Data?,
                   !ICCSanitizer.isCleanEncoderOutput(icc) {
                    return false
                }
            }
            guard hasOnlyDisplayMetadata(output, index: index, rebuiltHEIC: rebuiltHEIC) else { return false }
            let privateDictionaries = [kCGImagePropertyGPSDictionary, kCGImagePropertyIPTCDictionary,
                                       kCGImagePropertyExifAuxDictionary]
            guard privateDictionaries.allSatisfy({ after[$0] == nil }),
                  !after.keys.contains(where: { ($0 as String).lowercased().contains("maker") }) else { return false }
            let tiff = after[kCGImagePropertyTIFFDictionary] as? [CFString: Any] ?? [:]
            guard [kCGImagePropertyTIFFMake, kCGImagePropertyTIFFModel, kCGImagePropertyTIFFSoftware,
                   kCGImagePropertyTIFFHostComputer, kCGImagePropertyTIFFArtist,
                   kCGImagePropertyTIFFDateTime].allSatisfy({ tiff[$0] == nil }) else { return false }
            let exif = after[kCGImagePropertyExifDictionary] as? [String: Any] ?? [:]
            return !exif.keys.contains {
                let key = $0.lowercased()
                return ["serial", "lens", "maker", "owner", "comment", "time", "date"].contains { key.contains($0) }
            }
        }
    }

    private static func imageEntries(_ source: CGImageSource) -> [[CFString: Any]] {
        let properties = properties(source, nil)
        let contents = properties[kCGImagePropertyFileContentsDictionary] as? [CFString: Any] ?? [:]
        return [properties, contents] + (contents[kCGImagePropertyImages] as? [[CFString: Any]] ?? [])
    }

    private static func hasOnlyDisplayMetadata(_ output: CGImageSource, index: Int, rebuiltHEIC: Bool) -> Bool {
        let imageProperties = properties(output, index)
        let entries = [imageProperties] + imageEntries(output)
        guard entries.allSatisfy({ entry in
            (entry[kCGImagePropertyThumbnailImages] as? [Any] ?? []).isEmpty &&
                (entry[kCGImagePropertyAuxiliaryData] as? [Any] ?? []).isEmpty
        }) else { return false }

        // JPEG thumbnails (JFIF, JFXX, EXIF IFD1, IFD0 thumbnail tags) are ruled out structurally
        // by hasSafeJPEGHeaders without calling CGImageSourceCreateThumbnailAtIndex, which would
        // decode a full-resolution CGImage (e.g. 48 MP) on JPEG even with both synthesis flags false.
        // The large-HEIC writer only emits the primary image and its tiles.
        let thumbnailOptions = [kCGImageSourceCreateThumbnailFromImageIfAbsent: false,
                                kCGImageSourceCreateThumbnailFromImageAlways: false] as CFDictionary
        let type = CGImageSourceGetType(output) as String?
        if !rebuiltHEIC, type == UTType.heic.identifier,
           CGImageSourceCreateThumbnailAtIndex(output, index, thumbnailOptions) != nil {
            return false
        }

        var auxiliaryTypes = [kCGImageAuxiliaryDataTypeDepth, kCGImageAuxiliaryDataTypeDisparity,
                              kCGImageAuxiliaryDataTypePortraitEffectsMatte, kCGImageAuxiliaryDataTypeHDRGainMap,
                              kCGImageAuxiliaryDataTypeSemanticSegmentationSkinMatte,
                              kCGImageAuxiliaryDataTypeSemanticSegmentationHairMatte,
                              kCGImageAuxiliaryDataTypeSemanticSegmentationTeethMatte,
                              kCGImageAuxiliaryDataTypeSemanticSegmentationGlassesMatte,
                              kCGImageAuxiliaryDataTypeSemanticSegmentationSkyMatte]
        if #available(iOS 18, macOS 15, *) { auxiliaryTypes.append(kCGImageAuxiliaryDataTypeISOGainMap) }
        guard auxiliaryTypes.allSatisfy({ CGImageSourceCopyAuxiliaryDataInfoAtIndex(output, index, $0) == nil })
        else { return false }
        guard let metadata = CGImageSourceCopyMetadataAtIndex(output, index, nil),
              let tags = CGImageMetadataCopyTags(metadata) as? [CGImageMetadataTag] else { return true }
        let allowed: [String: Set<String>] = [
            "http://ns.adobe.com/tiff/1.0/": ["Orientation", "TileWidth", "TileLength", "XResolution", "YResolution",
                                           "ResolutionUnit", "Compression", "PhotometricInterpretation", "BitsPerSample",
                                           "SamplesPerPixel", "PlanarConfiguration", "ImageWidth", "ImageLength"],
            "http://ns.adobe.com/exif/1.0/": ["ColorSpace", "PixelXDimension", "PixelYDimension", "ExifVersion",
                                           "FlashpixVersion", "ComponentsConfiguration"],
        ]
        return tags.allSatisfy { tag in
            guard let namespace = CGImageMetadataTagCopyNamespace(tag), let name = CGImageMetadataTagCopyName(tag)
            else { return false }
            return allowed[namespace as String]?.contains(name as String) == true
        }
    }

    /// Rewrites APP2 `ICC_PROFILE\0` segments in a JPEG in place when the embedded ICC profile is
    /// non-canonical/unclean, avoiding full-resolution pixel recompression on large JPEGs.
    private static func sanitizeJPEGICCIfNeeded(at url: URL) throws {
        let bytes = try Data(contentsOf: url, options: .mappedIfSafe)
        guard bytes.starts(with: [0xff, 0xd8]) else { throw Failure.cannotScrub }
        var offset = 2
        var iccChunks: [Int: Data] = [:]
        var expectedTotal: Int?
        var segments: [(range: Range<Int>, isICC: Bool)] = []
        var sosOffset: Int?

        while offset + 4 <= bytes.count {
            guard bytes[offset] == 0xff else { throw Failure.cannotScrub }
            let marker = bytes[offset + 1]
            if marker == 0xff { offset += 1; continue }
            if marker == 0xda { sosOffset = offset; break }
            let length = Int(bytes[offset + 2]) * 256 + Int(bytes[offset + 3])
            let start = offset + 4
            let end = offset + 2 + length
            guard length >= 2, end <= bytes.count else { throw Failure.cannotScrub }
            let payload = bytes[start..<end]
            var isICC = false
            if marker == 0xe2, payload.starts(with: "ICC_PROFILE\0".utf8) {
                guard payload.count >= 14 else { throw Failure.cannotScrub }
                let seq = Int(bytes[start + 12])
                let total = Int(bytes[start + 13])
                guard seq >= 1, total >= 1, seq <= total,
                      expectedTotal == nil || expectedTotal == total,
                      iccChunks[seq] == nil else { throw Failure.cannotScrub }
                expectedTotal = total
                iccChunks[seq] = Data(bytes[(start + 14)..<end])
                isICC = true
            }
            segments.append((offset..<end, isICC))
            offset = end
        }
        guard let sosOffset else { throw Failure.cannotScrub }
        guard let total = expectedTotal else { return } // No ICC profile embedded.
        guard iccChunks.count == total else { throw Failure.cannotScrub }

        var rawICC = Data()
        for seq in 1...total {
            guard let chunk = iccChunks[seq] else { throw Failure.cannotScrub }
            rawICC.append(chunk)
        }
        if ICCSanitizer.isClean(rawICC) { return }

        let cleanICC = try ICCSanitizer.sanitize(rawICC)
        let maxChunk = 65533 - 14
        let chunkCount = max(1, (cleanICC.count + maxChunk - 1) / maxChunk)
        guard chunkCount <= 255 else { throw Failure.cannotScrub }

        var rebuilt = Data([0xff, 0xd8])
        var insertedICC = false
        for seg in segments {
            if seg.isICC {
                if !insertedICC {
                    insertedICC = true
                    for i in 0..<chunkCount {
                        let lo = i * maxChunk
                        let hi = min(lo + maxChunk, cleanICC.count)
                        let slice = cleanICC[lo..<hi]
                        let segLen = 2 + 12 + 2 + slice.count
                        rebuilt.append(contentsOf: [0xff, 0xe2, UInt8(segLen >> 8), UInt8(segLen & 0xFF)])
                        rebuilt.append(contentsOf: "ICC_PROFILE\0".utf8)
                        rebuilt.append(contentsOf: [UInt8(i + 1), UInt8(chunkCount)])
                        rebuilt.append(slice)
                    }
                }
            } else {
                rebuilt.append(bytes[seg.range])
            }
        }
        rebuilt.append(bytes[sosOffset...])
        try rebuilt.write(to: url, options: .atomic)
    }

    /// Rejects JPEG preview-bearing segments, private application markers, and unclean ICC profiles.
    /// The fresh encoder may emit JFIF, canonical/sanitized ICC, Adobe color info, and an orientation-only EXIF IFD.
    private static func hasSafeJPEGHeaders(_ url: URL) -> Bool {
        guard let bytes = try? Data(contentsOf: url, options: .mappedIfSafe),
              bytes.starts(with: [0xff, 0xd8]) else { return false }
        var offset = 2
        var iccChunks: [Int: Data] = [:]
        var expectedICCTotal: Int?
        while offset + 4 <= bytes.count {
            guard bytes[offset] == 0xff else { return false }
            let marker = bytes[offset + 1]
            if marker == 0xff { offset += 1; continue }
            if marker == 0xda {
                if let total = expectedICCTotal {
                    guard iccChunks.count == total else { return false }
                    var icc = Data()
                    for seq in 1...total {
                        guard let chunk = iccChunks[seq] else { return false }
                        icc.append(chunk)
                    }
                    guard ICCSanitizer.isClean(icc) else { return false }
                }
                return true
            }
            let length = Int(bytes[offset + 2]) * 256 + Int(bytes[offset + 3])
            let start = offset + 4
            let end = offset + 2 + length
            guard length >= 2, end <= bytes.count else { return false }
            let payload = bytes[start..<end]
            switch marker {
            case 0xe0:
                guard payload.count == 14, payload.starts(with: "JFIF\0".utf8),
                      bytes[end - 2] == 0, bytes[end - 1] == 0 else { return false }
            case 0xe1:
                guard payload.starts(with: "Exif\0\0".utf8), noJPEGThumbnailIFD(payload.dropFirst(6))
                else { return false }
            case 0xe2:
                guard payload.starts(with: "ICC_PROFILE\0".utf8), payload.count >= 14 else { return false }
                let seq = Int(bytes[start + 12])
                let total = Int(bytes[start + 13])
                guard seq >= 1, total >= 1, seq <= total,
                      expectedICCTotal == nil || expectedICCTotal == total,
                      iccChunks[seq] == nil else { return false }
                expectedICCTotal = total
                iccChunks[seq] = Data(bytes[(start + 14)..<end])
            case 0xee:
                guard payload.count == 12, payload.starts(with: "Adobe".utf8) else { return false }
            case 0xed:
                // ImageIO writes these two resources for an empty IPTC record:
                // resource 0x0404 with zero bytes and resource 0x0425 with MD5 of empty data.
                let emptyIPTC: [UInt8] = [
                    0x38, 0x42, 0x49, 0x4d, 0x04, 0x04, 0, 0, 0, 0, 0, 0,
                    0x38, 0x42, 0x49, 0x4d, 0x04, 0x25, 0, 0, 0, 0, 0, 16,
                    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04,
                    0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e,
                ]
                guard payload.starts(with: "Photoshop 3.0\0".utf8),
                      payload.dropFirst(14).elementsEqual(emptyIPTC) else { return false }
            case 0xe3...0xec, 0xef, 0xfe:
                return false
            default:
                break
            }
            offset = end
        }
        return false
    }

    private static func noJPEGThumbnailIFD(_ tiff: Data.SubSequence) -> Bool {
        guard tiff.count >= 8 else { return false }
        let start = tiff.startIndex
        let littleEndian = tiff[start] == 0x49 && tiff[start + 1] == 0x49
        guard littleEndian || (tiff[start] == 0x4d && tiff[start + 1] == 0x4d) else { return false }
        func integer(at index: Int, count: Int) -> Int {
            let bytes = tiff[index..<(index + count)]
            return (littleEndian ? Array(bytes.reversed()) : Array(bytes)).reduce(0) { $0 * 256 + Int($1) }
        }
        let offset = integer(at: start + 4, count: 4)
        guard offset >= 8, offset <= tiff.count - 6 else { return false }
        let ifd = start + offset
        let entryCount = integer(at: ifd, count: 2)
        let next = ifd + 2 + entryCount * 12
        guard next <= tiff.endIndex - 4 else { return false }
        // Reject SubIFDs (0x014a), StripOffsets (0x0111), and embedded JPEG thumbnail tags (0x0201/0x0202) in IFD0.
        let forbiddenTags: Set<Int> = [0x0111, 0x014a, 0x0201, 0x0202]
        for i in 0..<entryCount {
            let tag = integer(at: ifd + 2 + i * 12, count: 2)
            if forbiddenTags.contains(tag) { return false }
        }
        return integer(at: next, count: 4) == 0
    }

    private static func scrubVideo(_ input: URL, type: AVFileType, output: URL) async throws {
        let mime: String
        switch type {
        case .mov: mime = "video/quicktime"
        case .m4a: mime = "audio/mp4"
        default: mime = "video/mp4"
        }
        let asset = AVURLAsset(url: input, options: [AVURLAssetOverrideMIMETypeKey: mime])
        do {
            try await exportVideo(asset, type: type, output: output)
        } catch {
            if error is CancellationError { throw error }
            try? FileManager.default.removeItem(at: output)
            throw Failure.cannotScrub
        }
    }

    package enum VideoCodec: Equatable { case h264, hevc }

    private struct VideoTrackFilter: Sendable {
        let codec: VideoCodec
        let nalLengthSize: Int
    }

    private struct TrackPipeline: @unchecked Sendable {
        let mediaType: AVMediaType
        let readerOutput: AVAssetReaderTrackOutput
        let writerInput: AVAssetWriterInput
        let videoFilter: VideoTrackFilter?
        var firstSample: CMSampleBuffer?
    }

    private static func exportVideo(_ asset: AVURLAsset, type: AVFileType, output: URL) async throws {
        let allTracks = try await asset.load(.tracks)
        guard !allTracks.contains(where: { $0.mediaType == .muxed }) else { throw Failure.cannotScrub }
        let mediaTracks = allTracks.filter { $0.mediaType == .video || $0.mediaType == .audio }
        let videoTracks = mediaTracks.filter { $0.mediaType == .video }
        let audioTracks = mediaTracks.filter { $0.mediaType == .audio }
        if type == .m4a {
            guard videoTracks.isEmpty, !audioTracks.isEmpty else { throw Failure.cannotScrub }
        } else {
            guard !videoTracks.isEmpty else { throw Failure.cannotScrub }
        }

        // Remux compressed samples through AVAssetReader/AVAssetWriter so container metadata,
        // timed metadata/timecode tracks, and H.264/HEVC SEI NAL units are all stripped without
        // re-encoding pixels.
        let reader = try AVAssetReader(asset: asset)
        let writer = try AVAssetWriter(outputURL: output, fileType: type)
        writer.metadata = []

        var pipelines: [TrackPipeline] = []
        for track in mediaTracks {
            let formats = try await track.load(.formatDescriptions)
            guard formats.count == 1, let formatDesc = formats.first else { throw Failure.cannotScrub }
            let videoFilter: VideoTrackFilter?
            if track.mediaType == .video {
                videoFilter = try inspectVideoFormatDescription(formatDesc)
            } else {
                videoFilter = nil
            }
            let readerOutput = AVAssetReaderTrackOutput(track: track, outputSettings: nil)
            readerOutput.alwaysCopiesSampleData = false
            guard reader.canAdd(readerOutput) else { throw Failure.cannotScrub }
            reader.add(readerOutput)

            let writerInput = AVAssetWriterInput(mediaType: track.mediaType, outputSettings: nil, sourceFormatHint: formatDesc)
            writerInput.expectsMediaDataInRealTime = false
            writerInput.metadata = []
            if track.mediaType == .video {
                writerInput.transform = try await track.load(.preferredTransform)
                writerInput.mediaTimeScale = try await track.load(.naturalTimeScale)
            }
            guard writer.canAdd(writerInput) else { throw Failure.cannotScrub }
            writer.add(writerInput)

            pipelines.append(TrackPipeline(mediaType: track.mediaType, readerOutput: readerOutput,
                                           writerInput: writerInput, videoFilter: videoFilter, firstSample: nil))
        }

        guard reader.startReading(), writer.startWriting() else { throw Failure.cannotScrub }

        // Pull the first valid sample of each track to anchor writer.startSession cleanly. copyNextSampleBuffer
        // blocks, so it runs on a dispatch queue, never on a Swift concurrency thread (the pool can starve).
        let primed = UncheckedBox(pipelines)
        let sessionStart: CMTime = try await offPool {
            var minPTS: CMTime?
            for i in primed.value.indices {
                while let raw = primed.value[i].readerOutput.copyNextSampleBuffer() {
                    let sample: CMSampleBuffer
                    if let filter = primed.value[i].videoFilter {
                        guard let cleaned = try filterVideoSampleBuffer(raw, codec: filter.codec, nalLengthSize: filter.nalLengthSize)
                        else { continue }
                        sample = cleaned
                    } else {
                        sample = raw
                    }
                    primed.value[i].firstSample = sample
                    let pts = CMSampleBufferGetPresentationTimeStamp(sample)
                    if pts.isValid { minPTS = minPTS.map { CMTimeMinimum($0, pts) } ?? pts }
                    break
                }
                if primed.value[i].mediaType == .video || type == .m4a {
                    guard primed.value[i].firstSample != nil else { throw Failure.cannotScrub }
                }
            }
            guard let minPTS else { throw Failure.cannotScrub }
            return minPTS
        }
        pipelines = primed.value
        writer.startSession(atSourceTime: sessionStart)

        let state = RemuxState(reader: reader, writer: writer)
        try await withTaskCancellationHandler {
            try await withThrowingTaskGroup(of: Void.self) { group in
                for pipeline in pipelines {
                    group.addTask {
                        try await Self.pumpTrack(pipeline, state: state)
                    }
                }
                try await group.waitForAll()
            }
        } onCancel: {
            state.cancel()
        }
        try Task.checkCancellation()
        guard reader.status == .completed else { throw Failure.cannotScrub }
        await writer.finishWriting()
        guard writer.status == .completed else { throw Failure.cannotScrub }

        // Fail-closed verification: verify track counts, zero metadata tracks, clean container/track metadata,
        // and zero H.264/HEVC SEI NAL units in the output video streams.
        let result = AVURLAsset(url: output)
        let outputTracks = try await result.load(.tracks)
        for mediaType in Set(mediaTracks.map(\.mediaType)) {
            guard mediaTracks.filter({ $0.mediaType == mediaType }).count ==
                    outputTracks.filter({ $0.mediaType == mediaType }).count else { throw Failure.cannotScrub }
        }
        guard outputTracks.allSatisfy({ $0.mediaType == .video || $0.mediaType == .audio }) else {
            throw Failure.cannotScrub
        }
        try checkVideoMetadata(await result.load(.metadata))
        for track in outputTracks {
            try checkVideoMetadata(await track.load(.metadata))
            if track.mediaType == .video {
                try await verifyNoVideoSEI(in: result, track: track)
            }
        }
    }

    private final class RemuxState: @unchecked Sendable {
        let reader: AVAssetReader
        let writer: AVAssetWriter
        private let lock = NSLock()
        private var failed = false
        private var onCancelCallbacks: [() -> Void] = []

        init(reader: AVAssetReader, writer: AVAssetWriter) {
            self.reader = reader
            self.writer = writer
        }

        var isFailed: Bool { lock.lock(); defer { lock.unlock() }; return failed }

        func registerCancel(_ cb: @escaping () -> Void) {
            lock.lock()
            let alreadyFailed = failed
            if !alreadyFailed { onCancelCallbacks.append(cb) }
            lock.unlock()
            if alreadyFailed { cb() }
        }

        func cancel() {
            lock.lock()
            failed = true
            let cbs = onCancelCallbacks
            onCancelCallbacks = []
            lock.unlock()
            reader.cancelReading()
            writer.cancelWriting()
            for cb in cbs { cb() }
        }
    }

    private static func pumpTrack(_ pipeline: TrackPipeline, state: RemuxState) async throws {
        let queue = DispatchQueue(label: "se.klippel.sendndes.remux.\(pipeline.mediaType.rawValue)")
        final class Box: @unchecked Sendable {
            private let lock = NSLock()
            var pending: CMSampleBuffer?
            private var finished = false
            private var continuation: CheckedContinuation<Void, Error>?

            func setContinuation(_ c: CheckedContinuation<Void, Error>) -> Bool {
                lock.lock(); defer { lock.unlock() }
                if finished { return false }
                continuation = c
                return true
            }

            func finish(_ result: Result<Void, Error>, markFinished: () -> Void, onFailure: () -> Void) {
                lock.lock()
                if finished { lock.unlock(); return }
                finished = true
                let c = continuation
                continuation = nil
                lock.unlock()
                markFinished()
                if case .failure = result { onFailure() }
                c?.resume(with: result)
            }
        }
        let box = Box()
        box.pending = pipeline.firstSample
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            guard box.setContinuation(cont) else {
                cont.resume(throwing: CancellationError())
                return
            }
            state.registerCancel {
                box.finish(.failure(CancellationError()), markFinished: {}, onFailure: {})
            }
            pipeline.writerInput.requestMediaDataWhenReady(on: queue) {
                while pipeline.writerInput.isReadyForMoreMediaData {
                    if state.isFailed || Task.isCancelled {
                        box.finish(.failure(CancellationError()),
                                   markFinished: { pipeline.writerInput.markAsFinished() },
                                   onFailure: { state.cancel() })
                        return
                    }
                    if state.writer.status != .writing {
                        box.finish(.failure(Failure.cannotScrub),
                                   markFinished: { pipeline.writerInput.markAsFinished() },
                                   onFailure: { state.cancel() })
                        return
                    }
                    let sample: CMSampleBuffer?
                    if let first = box.pending {
                        box.pending = nil
                        sample = first
                    } else {
                        var nextSample: CMSampleBuffer?
                        while let raw = pipeline.readerOutput.copyNextSampleBuffer() {
                            if let filter = pipeline.videoFilter {
                                do {
                                    if let cleaned = try Self.filterVideoSampleBuffer(raw, codec: filter.codec, nalLengthSize: filter.nalLengthSize) {
                                        nextSample = cleaned
                                        break
                                    }
                                } catch {
                                    box.finish(.failure(error),
                                               markFinished: { pipeline.writerInput.markAsFinished() },
                                               onFailure: { state.cancel() })
                                    return
                                }
                            } else {
                                nextSample = raw
                                break
                            }
                        }
                        sample = nextSample
                    }
                    guard let sample else {
                        box.finish(.success(()),
                                   markFinished: { pipeline.writerInput.markAsFinished() },
                                   onFailure: {})
                        return
                    }
                    guard pipeline.writerInput.append(sample) else {
                        box.finish(.failure(Failure.cannotScrub),
                                   markFinished: { pipeline.writerInput.markAsFinished() },
                                   onFailure: { state.cancel() })
                        return
                    }
                }
            }
        }
    }

    private static func inspectVideoFormatDescription(_ formatDesc: CMFormatDescription) throws -> VideoTrackFilter {
        let codecFourCC = CMFormatDescriptionGetMediaSubType(formatDesc)
        let h264Avc3: FourCharCode = 0x61766333 // 'avc3'
        let hevcHev1: FourCharCode = 0x68657631 // 'hev1'
        var nalLength: Int32 = 0
        let codec: VideoCodec
        if codecFourCC == kCMVideoCodecType_H264 || codecFourCC == h264Avc3 {
            let status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                formatDesc, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                parameterSetCountOut: nil, nalUnitHeaderLengthOut: &nalLength
            )
            guard status == noErr, [1, 2, 4].contains(Int(nalLength)) else { throw Failure.cannotScrub }
            codec = .h264
        } else if codecFourCC == kCMVideoCodecType_HEVC || codecFourCC == hevcHev1 {
            let status = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                formatDesc, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                parameterSetCountOut: nil, nalUnitHeaderLengthOut: &nalLength
            )
            guard status == noErr, [1, 2, 4].contains(Int(nalLength)) else { throw Failure.cannotScrub }
            // Ensure hvcC does not smuggle SEI NAL arrays (only VPS=32, SPS=33, PPS=34 are allowed).
            if let ext = CMFormatDescriptionGetExtensions(formatDesc) as? [CFString: Any],
               let atoms = ext[kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms] as? [String: Any],
               let hvcC = atoms["hvcC"] as? Data {
                _ = try HEICRewriter.validateHEVCConfiguration(hvcC)
            }
            codec = .hevc
        } else {
            throw Failure.cannotScrub
        }
        return VideoTrackFilter(codec: codec, nalLengthSize: Int(nalLength))
    }

    /// Strips H.264 SEI (`nal_unit_type == 6`) and HEVC prefix/suffix SEI (`nal_unit_type == 39, 40`)
    /// from length-prefixed AVCC/HVCC sample bytes. Fails closed on malformed NAL framing.
    package static func stripSEIFromSampleBytes(_ data: Data, codec: VideoCodec, nalLengthSize: Int) throws -> (cleaned: Data, strippedCount: Int) {
        guard [1, 2, 4].contains(nalLengthSize) else { throw Failure.cannotScrub }
        var offset = data.startIndex
        var cleaned = Data()
        cleaned.reserveCapacity(data.count)
        var strippedCount = 0
        let minPayload = codec == .hevc ? 2 : 1
        while offset < data.endIndex {
            guard data.endIndex - offset >= nalLengthSize else { throw Failure.cannotScrub }
            var length = 0
            for i in 0..<nalLengthSize {
                length = (length << 8) | Int(data[offset + i])
            }
            let payloadStart = offset + nalLengthSize
            let payloadEnd = payloadStart + length
            guard length >= minPayload, payloadEnd <= data.endIndex else { throw Failure.cannotScrub }
            let headerByte = data[payloadStart]
            guard (headerByte & 0x80) == 0 else { throw Failure.cannotScrub }
            let isSEI: Bool
            switch codec {
            case .h264:
                let nalType = headerByte & 0x1F
                guard nalType != 0 else { throw Failure.cannotScrub }
                isSEI = (nalType == 6)
            case .hevc:
                let nalType = (headerByte >> 1) & 0x3F
                isSEI = (nalType == 39 || nalType == 40)
            }
            if isSEI {
                strippedCount += 1
            } else {
                cleaned.append(data[offset..<payloadEnd])
            }
            offset = payloadEnd
        }
        return (cleaned, strippedCount)
    }

    private static func filterVideoSampleBuffer(_ sampleBuffer: CMSampleBuffer, codec: VideoCodec, nalLengthSize: Int) throws -> CMSampleBuffer? {
        let numSamples = CMSampleBufferGetNumSamples(sampleBuffer)
        guard numSamples > 0, let blockBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else {
            return sampleBuffer
        }
        let totalLength = CMBlockBufferGetDataLength(blockBuffer)
        if totalLength == 0 { return nil }
        var raw = Data(count: totalLength)
        let copyStatus = raw.withUnsafeMutableBytes { ptr -> OSStatus in
            guard let base = ptr.baseAddress else { return -1 }
            return CMBlockBufferCopyDataBytes(blockBuffer, atOffset: 0, dataLength: totalLength, destination: base)
        }
        guard copyStatus == kCMBlockBufferNoErr else { throw Failure.cannotScrub }

        var timings = [CMSampleTimingInfo](repeating: CMSampleTimingInfo(), count: numSamples)
        var timingCount = 0
        let timingStatus = CMSampleBufferGetSampleTimingInfoArray(sampleBuffer, entryCount: numSamples,
                                                                 arrayToFill: &timings, entriesNeededOut: &timingCount)
        guard timingStatus == noErr else { throw Failure.cannotScrub }
        let oldAttachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]]

        var combinedCleaned = Data()
        combinedCleaned.reserveCapacity(totalLength)
        var keptSizes: [Int] = []
        var keptTimings: [CMSampleTimingInfo] = []
        var keptAttachments: [[CFString: Any]] = []
        var totalStripped = 0
        var cursor = 0

        for i in 0..<numSamples {
            let sampleSize = CMSampleBufferGetSampleSize(sampleBuffer, at: i)
            guard sampleSize >= 0, cursor + sampleSize <= totalLength else { throw Failure.cannotScrub }
            let slice = raw[cursor..<(cursor + sampleSize)]
            cursor += sampleSize
            let (cleaned, stripped) = try stripSEIFromSampleBytes(slice, codec: codec, nalLengthSize: nalLengthSize)
            totalStripped += stripped
            if !cleaned.isEmpty {
                combinedCleaned.append(cleaned)
                keptSizes.append(cleaned.count)
                if i < timingCount { keptTimings.append(timings[i]) }
                else if let first = timings.first { keptTimings.append(first) }
                if let oldAttachments, i < oldAttachments.count { keptAttachments.append(oldAttachments[i]) }
                else { keptAttachments.append([:]) }
            }
        }
        guard cursor == totalLength else { throw Failure.cannotScrub }
        if totalStripped == 0 { return sampleBuffer }
        if keptSizes.isEmpty { return nil }

        var newBlock: CMBlockBuffer?
        let allocStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: combinedCleaned.count,
            blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0,
            dataLength: combinedCleaned.count, flags: 0, blockBufferOut: &newBlock
        )
        guard allocStatus == kCMBlockBufferNoErr, let newBlock else { throw Failure.cannotScrub }
        let writeStatus = combinedCleaned.withUnsafeBytes { ptr -> OSStatus in
            guard let base = ptr.baseAddress else { return -1 }
            return CMBlockBufferReplaceDataBytes(with: base, blockBuffer: newBlock, offsetIntoDestination: 0, dataLength: combinedCleaned.count)
        }
        guard writeStatus == kCMBlockBufferNoErr else { throw Failure.cannotScrub }

        var outBuffer: CMSampleBuffer?
        let createStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: newBlock,
            formatDescription: CMSampleBufferGetFormatDescription(sampleBuffer),
            sampleCount: keptSizes.count,
            sampleTimingEntryCount: keptTimings.count,
            sampleTimingArray: keptTimings,
            sampleSizeEntryCount: keptSizes.count,
            sampleSizeArray: keptSizes,
            sampleBufferOut: &outBuffer
        )
        guard createStatus == noErr, let outBuffer else { throw Failure.cannotScrub }
        if let newAttachments = CMSampleBufferGetSampleAttachmentsArray(outBuffer, createIfNecessary: true) {
            for (i, dict) in keptAttachments.enumerated() where !dict.isEmpty {
                // Each element is a CFMutableDictionary, toll-free bridged to NSMutableDictionary, which keeps
                // its own references to the keys and values (no unmanaged pointers to temporaries).
                guard i < CFArrayGetCount(newAttachments) else { throw Failure.cannotScrub }
                let target = unsafeBitCast(CFArrayGetValueAtIndex(newAttachments, i), to: NSMutableDictionary.self)
                for (k, v) in dict { target[k] = v }
            }
        }
        return outBuffer
    }

    private static func verifyNoVideoSEI(in asset: AVAsset, track: AVAssetTrack) async throws {
        let formats = try await track.load(.formatDescriptions)
        guard formats.count == 1, let formatDesc = formats.first else { throw Failure.cannotScrub }
        let filter = try inspectVideoFormatDescription(formatDesc)
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: track, outputSettings: nil)
        guard reader.canAdd(output) else { throw Failure.cannotScrub }
        reader.add(output)
        guard reader.startReading() else { throw Failure.cannotScrub }
        let job = UncheckedBox((reader, output))
        try await offPool {
            let (reader, output) = job.value
            var sampleCount = 0
            while let sample = output.copyNextSampleBuffer() {
                guard let block = CMSampleBufferGetDataBuffer(sample) else { continue }
                let total = CMBlockBufferGetDataLength(block)
                var bytes = Data(count: total)
                let status = bytes.withUnsafeMutableBytes { ptr -> OSStatus in
                    guard let base = ptr.baseAddress else { return -1 }
                    return CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: total, destination: base)
                }
                guard status == kCMBlockBufferNoErr else { throw Failure.cannotScrub }
                let n = CMSampleBufferGetNumSamples(sample)
                var cursor = 0
                for i in 0..<n {
                    let sz = CMSampleBufferGetSampleSize(sample, at: i)
                    guard sz >= 0, cursor + sz <= total else { throw Failure.cannotScrub }
                    let (_, stripped) = try stripSEIFromSampleBytes(bytes[cursor..<(cursor + sz)],
                                                                    codec: filter.codec,
                                                                    nalLengthSize: filter.nalLengthSize)
                    guard stripped == 0 else { throw Failure.cannotScrub }
                    cursor += sz
                    sampleCount += 1
                }
            }
            guard reader.status == .completed, sampleCount > 0 else { throw Failure.cannotScrub }
        }
    }

    /// Runs blocking AVFoundation work (copyNextSampleBuffer) on a dispatch queue and awaits it.
    private static func offPool<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
            DispatchQueue.global(qos: .userInitiated).async { c.resume(with: Result { try body() }) }
        }
    }

    private final class UncheckedBox<T>: @unchecked Sendable {
        var value: T
        init(_ value: T) { self.value = value }
    }

    private static func checkVideoMetadata(_ items: [AVMetadataItem]) throws {
        let privateFields = ["location", "gps", "make", "model", "software", "serial", "author", "artist", "creator", "creationdate", "creationtime", "title", "description", "comment"]
        for item in items {
            let key = [item.identifier?.rawValue, item.commonKey?.rawValue, item.key as? String]
                .compactMap { $0 }.joined(separator: " ").lowercased()
            if privateFields.contains(where: { key.contains($0) }) { throw Failure.cannotScrub }
        }
    }
}
