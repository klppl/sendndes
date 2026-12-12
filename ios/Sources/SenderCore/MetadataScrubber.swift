@preconcurrency import AVFoundation
import Foundation
import ImageIO
import UniformTypeIdentifiers

public enum MetadataScrubber {
    public enum Status: Equatable, Sendable {
        case removed, removedWithPhotoEffects, unsupported, kept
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
            return Scrubbed(url: output, photoEffectsRemoved: effects)
        }

        let ext = input.pathExtension.lowercased()
        let declaredTypes = [type, UTType(filenameExtension: ext)].compactMap { $0 }
        let fileType: AVFileType?
        switch ext {
        case "mov": fileType = .mov
        case "mp4": fileType = .mp4
        case "m4v": fileType = .m4v
        default:
            switch type {
            case .quickTimeMovie: fileType = .mov
            case .mpeg4Movie: fileType = .mp4
            case UTType(AVFileType.m4v.rawValue): fileType = .m4v
            default:
                fileType = try declaredTypes.allSatisfy({ $0.isDynamic || $0 == .data || $0 == .item })
                    ? sniffVideoOrRejectMedia(input) : nil
            }
        }
        if let fileType {
            let outputExtension = fileType == .mov ? "mov" : fileType == .m4v ? "m4v" : "mp4"
            let output = directory.appendingPathComponent("scrubbed").appendingPathExtension(outputExtension)
            try await scrubVideo(input, type: fileType, output: output)
            try protect(output)
            return Scrubbed(url: output, photoEffectsRemoved: false)
        }
        if declaredTypes.contains(where: { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) }) {
            throw Failure.cannotScrub
        }
        return nil
    }

    /// AVFoundation needs a type hint to open an extensionless movie. ImageIO has
    /// already had a chance to recognize the input before we check its signature.
    private static func sniffVideoOrRejectMedia(_ input: URL) throws -> AVFileType? {
        let file = try FileHandle(forReadingFrom: input)
        defer { try? file.close() }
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
        guard prefix.count >= 8 else { return nil }
        let atom = String(decoding: prefix[4..<8], as: UTF8.self)
        if prefix.starts(with: "RIFF".utf8), prefix.count >= 12,
           ["AVI ", "AVIX", "WEBP"].contains(String(decoding: prefix[8..<12], as: UTF8.self)) {
            throw Failure.cannotScrub
        }
        if ["moov", "wide", "mdat"].contains(atom) { return .mov }
        guard atom == "ftyp", prefix.count >= 12 else { return nil }
        let major = String(decoding: prefix[8..<12], as: UTF8.self)
        let imageBrands: Set<String> = ["heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs",
                                        "mif1", "mif2", "msf1", "avif", "avis"]
        if imageBrands.contains(major) { throw Failure.cannotScrub }
        if major == "qt  " { return .mov }
        if major == "M4V " { return .m4v }
        return .mp4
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
           rewriteFromSource(source, type: type, count: count, output: output),
           validImage(at: output, matching: source) {
            return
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
                guard let image = CGImageSourceCreateImageAtIndex(source, index, nil) else {
                    throw Failure.cannotScrub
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
        if CGImageSourceGetType(output) as String? == UTType.jpeg.identifier,
           !hasSafeJPEGHeaders(url) { return false }
        return (0..<CGImageSourceGetCount(output)).allSatisfy { index in
            let before = properties(original, index)
            let after = properties(output, index)
            for key in [kCGImagePropertyPixelWidth, kCGImagePropertyPixelHeight] {
                guard let value = before[key] as? Int, value == after[key] as? Int else { return false }
            }
            let orientation = before[kCGImagePropertyOrientation] as? Int ?? 1
            guard orientation == (after[kCGImagePropertyOrientation] as? Int ?? 1) else { return false }
            if CGImageSourceGetType(output) as String? == UTType.heic.identifier,
               before[kCGImagePropertyProfileName] as? String != after[kCGImagePropertyProfileName] as? String {
                return false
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

        // Some ImageIO decoders return the full image here even when both synthesis
        // flags are false. For JPEG, the file headers also rule out a same-size thumbnail.
        let thumbnailOptions = [kCGImageSourceCreateThumbnailFromImageIfAbsent: false,
                                kCGImageSourceCreateThumbnailFromImageAlways: false] as CFDictionary
        let type = CGImageSourceGetType(output) as String?
        // The large-HEIC writer only emits the primary image and its tiles. The
        // container properties above check for preview items without pixel decoding.
        if !rebuiltHEIC, type == UTType.jpeg.identifier || type == UTType.heic.identifier,
           let thumbnail = CGImageSourceCreateThumbnailAtIndex(output, index, thumbnailOptions) {
            guard type == UTType.jpeg.identifier,
                  thumbnail.width == imageProperties[kCGImagePropertyPixelWidth] as? Int,
                  thumbnail.height == imageProperties[kCGImagePropertyPixelHeight] as? Int else { return false }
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

    /// Rejects JPEG preview-bearing segments and private application markers. The fresh
    /// encoder may emit JFIF, ICC, Adobe color information and an orientation-only EXIF IFD.
    private static func hasSafeJPEGHeaders(_ url: URL) -> Bool {
        guard let bytes = try? Data(contentsOf: url, options: .mappedIfSafe),
              bytes.starts(with: [0xff, 0xd8]) else { return false }
        var offset = 2
        while offset + 4 <= bytes.count {
            guard bytes[offset] == 0xff else { return false }
            let marker = bytes[offset + 1]
            if marker == 0xff { offset += 1; continue }
            if marker == 0xda { return true }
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
                guard payload.starts(with: "ICC_PROFILE\0".utf8) else { return false }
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
        let next = ifd + 2 + integer(at: ifd, count: 2) * 12
        return next <= tiff.endIndex - 4 && integer(at: next, count: 4) == 0
    }

    private static func scrubVideo(_ input: URL, type: AVFileType, output: URL) async throws {
        let mime = type == .mov ? "video/quicktime" : "video/mp4"
        let asset = AVURLAsset(url: input, options: [AVURLAssetOverrideMIMETypeKey: mime])
        do {
            try await exportVideo(asset, type: type, output: output)
        } catch {
            if error is CancellationError { throw error }
            try? FileManager.default.removeItem(at: output)
            throw Failure.cannotScrub
        }
    }

    private static func exportVideo(_ asset: AVURLAsset, type: AVFileType, output: URL) async throws {
        let sourceTracks = try await asset.load(.tracks).filter { $0.mediaType != .metadata }
        guard sourceTracks.contains(where: { $0.mediaType == .video }) else { throw Failure.cannotScrub }

        // Passthrough of the source asset can retain QuickTime tags even with an empty
        // metadata array. Build a composition from its tracks without copying container or
        // timed metadata. The export session remuxes the compressed media.
        let composition = AVMutableComposition()
        for source in sourceTracks {
            guard let track = composition.addMutableTrack(withMediaType: source.mediaType,
                                                          preferredTrackID: kCMPersistentTrackID_Invalid)
            else { throw Failure.cannotScrub }
            let range = try await source.load(.timeRange)
            try track.insertTimeRange(range, of: source, at: range.start)
            track.preferredTransform = try await source.load(.preferredTransform)
            track.naturalTimeScale = try await source.load(.naturalTimeScale)
        }
        guard let export = AVAssetExportSession(asset: composition, presetName: AVAssetExportPresetPassthrough),
              export.supportedFileTypes.contains(type) else { throw Failure.cannotScrub }
        export.metadata = []
        export.metadataItemFilter = .forSharing()
        if #available(iOS 18, macOS 15, *) {
            try await export.export(to: output, as: type)
        } else {
            export.outputURL = output
            export.outputFileType = type
            let cancellable = LegacyExport(session: export)
            await withTaskCancellationHandler {
                await cancellable.session.export()
            } onCancel: {
                cancellable.session.cancelExport()
            }
            try Task.checkCancellation()
            guard export.status == .completed else { throw Failure.cannotScrub }
        }

        let result = AVURLAsset(url: output)
        let outputTracks = try await result.load(.tracks)
        for mediaType in Set(sourceTracks.map(\.mediaType)) {
            guard sourceTracks.filter({ $0.mediaType == mediaType }).count ==
                    outputTracks.filter({ $0.mediaType == mediaType }).count else { throw Failure.cannotScrub }
        }
        // Timed metadata tracks can carry location independently of container tags.
        guard !outputTracks.contains(where: { $0.mediaType == .metadata }) else { throw Failure.cannotScrub }
        try checkVideoMetadata(await result.load(.metadata))
        for track in outputTracks {
            try checkVideoMetadata(await track.load(.metadata))
        }
    }

    // The session is configured before use. AVFoundation supports cancellation
    // while an export is running, which is the only concurrent access here.
    private struct LegacyExport: @unchecked Sendable {
        let session: AVAssetExportSession
    }

    private static func checkVideoMetadata(_ items: [AVMetadataItem]) throws {
        let privateFields = ["location", "gps", "make", "model", "software", "serial", "author", "artist", "creator", "creationdate", "creationtime"]
        for item in items {
            let key = [item.identifier?.rawValue, item.commonKey?.rawValue, item.key as? String]
                .compactMap { $0 }.joined(separator: " ").lowercased()
            if privateFields.contains(where: { key.contains($0) }) { throw Failure.cannotScrub }
        }
    }
}
