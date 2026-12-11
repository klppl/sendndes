@preconcurrency import AVFoundation
import Foundation
import ImageIO
import UniformTypeIdentifiers

public enum MetadataScrubber {
    public enum Status: Equatable, Sendable {
        case removed, unsupported, kept
    }

    public enum Failure: Error {
        case cannotScrub
    }

    /// Writes a sanitized file into a job's private scratch directory. A nil result means this
    /// file type has no scrubber. Errors for recognized media must never fall back to the original.
    static func scrub(_ input: URL, type: UTType?, into directory: URL) async throws -> URL? {
        let options = [kCGImageSourceShouldCache: false] as CFDictionary
        let source = CGImageSourceCreateWithURL(input as CFURL, options)
        let destinationTypes = CGImageDestinationCopyTypeIdentifiers() as? [String] ?? []
        if let source, let identifier = CGImageSourceGetType(source),
           UTType(identifier as String)?.conforms(to: .image) == true {
            guard destinationTypes.contains(identifier as String) else { return nil }
            let output = directory.appendingPathComponent("scrubbed").appendingPathExtension(input.pathExtension)
            try scrubImage(source, type: identifier, output: output)
            return output
        }

        let ext = input.pathExtension.lowercased()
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
            default: fileType = nil
            }
        }
        if let fileType {
            let output = directory.appendingPathComponent("scrubbed").appendingPathExtension(ext)
            try await scrubVideo(input, type: fileType, output: output)
            return output
        }
        // A declared ImageIO-writable image that failed to open is a scrub failure, not an
        // unsupported attachment. Read-only formats cannot be rewritten in the same format.
        if let type, type.conforms(to: .image), destinationTypes.contains(type.identifier) {
            throw Failure.cannotScrub
        }
        return nil
    }

    private static func scrubImage(_ source: CGImageSource, type: CFString, output: URL) throws {
        let count = CGImageSourceGetCount(source)
        guard count > 0 else { throw Failure.cannotScrub }
        // Replacing metadata can preserve compressed pixels, ICC data, and HEIF auxiliary
        // images on formats ImageIO can copy. Check every frame before accepting that output.
        let primary = CGImageSourceGetPrimaryImageIndex(source)
        let metadata = CGImageMetadataCreateMutable()
        if let orientation = properties(source, primary)[kCGImagePropertyOrientation] as? NSNumber {
            CGImageMetadataSetValueMatchingImageProperty(metadata, kCGImagePropertyTIFFDictionary,
                                                        kCGImagePropertyTIFFOrientation, orientation)
        }
        let copyOptions: [CFString: Any] = [
            kCGImageDestinationMetadata: metadata,
            kCGImageMetadataShouldExcludeGPS: true,
            kCGImageMetadataShouldExcludeXMP: true,
        ]
        if let destination = CGImageDestinationCreateWithURL(output as CFURL, type, count, nil),
           CGImageDestinationCopyImageSource(destination, source, copyOptions as CFDictionary, nil),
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
                CGImageDestinationAddImage(destination, image, options as CFDictionary)
            }
        }
        guard CGImageDestinationFinalize(destination), validImage(at: output, matching: source) else {
            throw Failure.cannotScrub
        }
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

    private static func validImage(at url: URL, matching original: CGImageSource) -> Bool {
        guard let output = CGImageSourceCreateWithURL(url as CFURL, nil),
              CGImageSourceGetCount(output) == CGImageSourceGetCount(original) else { return false }
        return (0..<CGImageSourceGetCount(output)).allSatisfy { index in
            let before = properties(original, index)
            let after = properties(output, index)
            for key in [kCGImagePropertyPixelWidth, kCGImagePropertyPixelHeight] {
                guard let value = before[key] as? Int, value == after[key] as? Int else { return false }
            }
            let orientation = before[kCGImagePropertyOrientation] as? Int ?? 1
            guard orientation == (after[kCGImagePropertyOrientation] as? Int ?? 1) else { return false }
            let privateDictionaries = [kCGImagePropertyGPSDictionary, kCGImagePropertyIPTCDictionary,
                                       kCGImagePropertyExifAuxDictionary]
            guard privateDictionaries.allSatisfy({ after[$0] == nil }),
                  !after.keys.contains(where: { ($0 as String).lowercased().contains("maker") }) else { return false }
            let tiff = after[kCGImagePropertyTIFFDictionary] as? [CFString: Any] ?? [:]
            guard [kCGImagePropertyTIFFMake, kCGImagePropertyTIFFModel, kCGImagePropertyTIFFSoftware,
                   kCGImagePropertyTIFFHostComputer, kCGImagePropertyTIFFArtist].allSatisfy({ tiff[$0] == nil })
            else { return false }
            let png = after[kCGImagePropertyPNGDictionary] as? [CFString: Any] ?? [:]
            guard [kCGImagePropertyPNGAuthor, kCGImagePropertyPNGSoftware,
                   kCGImagePropertyPNGDescription].allSatisfy({ png[$0] == nil }) else { return false }
            let exif = after[kCGImagePropertyExifDictionary] as? [String: Any] ?? [:]
            return !exif.keys.contains {
                let key = $0.lowercased()
                return key.contains("serial") || key.contains("lens") || key.contains("maker") ||
                    key.contains("owner") || key.contains("comment")
            }
        }
    }

    private static func scrubVideo(_ input: URL, type: AVFileType, output: URL) async throws {
        let asset = AVURLAsset(url: input)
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
            await export.export()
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

    private static func checkVideoMetadata(_ items: [AVMetadataItem]) throws {
        let privateFields = ["location", "gps", "make", "model", "software", "serial", "author", "artist", "creator"]
        for item in items {
            let key = [item.identifier?.rawValue, item.commonKey?.rawValue, item.key as? String]
                .compactMap { $0 }.joined(separator: " ").lowercased()
            if privateFields.contains(where: { key.contains($0) }) { throw Failure.cannotScrub }
        }
    }
}
