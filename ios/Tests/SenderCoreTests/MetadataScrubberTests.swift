@preconcurrency import AVFoundation
import CoreGraphics
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import SenderCore

struct MetadataScrubberTests {
    private let captureDate = "2025:03:04 05:06:07"
    private let xmpCreator = "Private-XMP-Creator-7550"
    private let auxCreator = "Private-Aux-Creator-7591"

    private func customMetadata(_ creator: String) throws -> CGMutableImageMetadata {
        let metadata = CGImageMetadataCreateMutable()
        try #require(CGImageMetadataRegisterNamespaceForPrefix(metadata, "https://fixture.invalid/ns/" as CFString,
                                                               "fixture" as CFString, nil))
        try #require(CGImageMetadataSetValueWithPath(metadata, nil, "fixture:creator" as CFString, creator as CFString))
        return metadata
    }

    private func verifyRemovedBytes(_ strings: [String], from input: URL, to output: URL) throws {
        let original = try Data(contentsOf: input)
        let scrubbed = try Data(contentsOf: output)
        for marker in strings {
            let bytes = Data(marker.utf8)
            try #require(original.range(of: bytes) != nil, "Fixture must contain \(marker)")
            #expect(scrubbed.range(of: bytes) == nil, "Leaks \(marker) in serialized output")
        }
    }

    @Test(arguments: [5712, 8064])
    func fullResolutionHEIC(width: Int) async throws {
        let height = width * 3 / 4
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("iphone.heic")
        try writeFullResolutionHEIC(input, width: width, height: height)
        let source = try #require(CGImageSourceCreateWithURL(input as CFURL, nil))
        try #require(CGImageSourceCopyAuxiliaryDataInfoAtIndex(source, 0, kCGImageAuxiliaryDataTypeDisparity) != nil)
        let result = try await MetadataScrubber.scrub(input, type: .heic, into: directory)
        #expect(result?.photoEffectsRemoved == true)
        let output = try #require(result).url
        try verifyRemovedBytes([xmpCreator, auxCreator, captureDate, "Private-Software-6852"],
                               from: input, to: output)
        let scrubbed = try #require(CGImageSourceCreateWithURL(output as CFURL, nil))
        let properties = try #require(CGImageSourceCopyPropertiesAtIndex(scrubbed, 0, nil) as? [CFString: Any])
        #expect(properties[kCGImagePropertyPixelWidth] as? Int == width)
        #expect(properties[kCGImagePropertyPixelHeight] as? Int == height)
        #expect(properties[kCGImagePropertyOrientation] as? Int == 6)
        #expect(properties[kCGImagePropertyProfileName] as? String == "Display P3")
        #expect(CGImageSourceCopyAuxiliaryDataInfoAtIndex(scrubbed, 0, kCGImageAuxiliaryDataTypeDisparity) == nil)
        #expect(try previewPixels(scrubbed) == previewPixels(source))
    }

    @Test func malformedFullResolutionContainerFailsClosed() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("iphone.heic")
        try writeFullResolutionHEIC(input, width: 5712, height: 4284)
        let handle = try FileHandle(forWritingTo: input)
        _ = try handle.seekToEnd()
        try handle.write(contentsOf: Data([0xff]))
        try handle.close()
        await #expect(throws: MetadataScrubber.Failure.cannotScrubLargePhoto) {
            try await MetadataScrubber.scrub(input, type: .heic, into: directory)
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["iphone.heic"])
    }

    @Test(arguments: ["irot", "iloc"])
    func malformedHEICPropertyOrExtent(_ box: String) throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("iphone.heic")
        try writeFullResolutionHEIC(input, width: 5712, height: 4284)
        var fixture = try Data(contentsOf: input)
        if box == "irot" {
            // Replace the four-byte clli payload's type so it becomes an irot
            // with trailing bytes, without shifting any absolute item offsets.
            let property = try #require(fixture.range(of: Data("clli".utf8)))
            try #require(fixture[(property.lowerBound - 4)..<property.lowerBound].elementsEqual([0, 0, 0, 12]))
            fixture.replaceSubrange(property, with: "irot".utf8)
        } else {
            let type = try #require(fixture.range(of: Data("iloc".utf8)))
            let size = fixture[(type.lowerBound - 4)..<type.lowerBound].reduce(0) { $0 * 256 + Int($1) }
            let end = type.lowerBound - 4 + size
            try #require(fixture[(type.upperBound + 4)..<(type.upperBound + 6)].elementsEqual([0x44, 0]))
            try #require(end <= fixture.count && end >= type.upperBound + 8)
            // The final extent belongs to the excluded auxiliary XMP item.
            fixture.replaceSubrange((end - 4)..<end, with: [0xff, 0xff, 0xff, 0xff])
        }
        try fixture.write(to: input)
        let output = directory.appendingPathComponent("scrubbed.heic")
        #expect(throws: MetadataScrubber.Failure.cannotScrub) { try HEICRewriter.rewrite(input, to: output) }
        #expect(!FileManager.default.fileExists(atPath: output.path))
    }

    @Test(arguments: [
        ("FLV", [0x46, 0x4c, 0x56, 1] as [UInt8]),
        ("ASF", [0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11]),
        ("MPEG-PS", [0, 0, 1, 0xba]),
        ("MPEG-TS", [0x47] + Array(repeating: 0, count: 187) + [0x47]),
        ("Ogg", Array("OggS".utf8)),
    ])
    func extensionlessUnsupportedMediaDeclaredAsDataFailsClosed(fixture: (String, [UInt8])) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("attachment")
        try Data(fixture.1).write(to: input)
        await #expect(throws: MetadataScrubber.Failure.cannotScrub, "\(fixture.0)") {
            try await MetadataScrubber.scrub(input, type: .data, into: directory)
        }
    }

    @Test func theContentDecidesEvenUnderAMovieName() async throws {
        // R3-07: the signature is sniffed before the name is trusted. Matroska named .mp4 is refused up front.
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("clip.mp4")
        try Data([0x1a, 0x45, 0xdf, 0xa3] + [UInt8](repeating: 0, count: 60)).write(to: input)
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try MetadataScrubber.needsScrubbing(input, type: .mpeg4Movie)
        }
    }

    @Test func extensionlessWebPDeclaredAsDataFailsClosed() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("attachment")
        let bytes = try #require(Data(base64Encoded: "UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA"))
        try bytes.write(to: input)
        await #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            try await MetadataScrubber.scrub(input, type: .data, into: directory)
        }
    }

    private func previewPixels(_ source: CGImageSource) throws -> Data {
        let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                                        kCGImageSourceThumbnailMaxPixelSize: 128,
                                        kCGImageSourceShouldCache: false]
        let preview = try #require(CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary))
        return try #require(preview.dataProvider?.data) as Data
    }

    private func writeFullResolutionHEIC(_ url: URL, width: Int, height: Int, colorSpace: CGColorSpace? = nil) throws {
        let space = try colorSpace ?? #require(CGColorSpace(name: CGColorSpace.displayP3))
        let context = try #require(CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: space,
                                             bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(red: 0.2, green: 0.4, blue: 0.7, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.setFillColor(red: 0.8, green: 0.3, blue: 0.1, alpha: 1)
        context.fill(CGRect(x: width / 3, y: height / 4, width: width / 2, height: height / 3))
        let destination = try #require(CGImageDestinationCreateWithURL(url as CFURL, UTType.heic.identifier as CFString, 1, nil))
        let metadata = CGImageMetadataCreateMutable()
        try #require(CGImageMetadataRegisterNamespaceForPrefix(metadata, "https://fixture.invalid/ns/" as CFString,
                                                               "fixture" as CFString, nil))
        try #require(CGImageMetadataSetValueWithPath(metadata, nil, "fixture:creator" as CFString, xmpCreator as CFString))
        try #require(CGImageMetadataSetValueMatchingImageProperty(metadata, kCGImagePropertyTIFFDictionary,
                                                                 kCGImagePropertyTIFFSoftware, "Private-Software-6852" as CFString))
        try #require(CGImageMetadataSetValueMatchingImageProperty(metadata, kCGImagePropertyTIFFDictionary,
                                                                 kCGImagePropertyTIFFOrientation, 6 as NSNumber))
        try #require(CGImageMetadataSetValueMatchingImageProperty(metadata, kCGImagePropertyTIFFDictionary,
                                                                 kCGImagePropertyTIFFDateTime, captureDate as CFString))
        try #require(CGImageMetadataSetValueMatchingImageProperty(metadata, kCGImagePropertyExifDictionary,
                                                                 kCGImagePropertyExifDateTimeOriginal, captureDate as CFString))
        CGImageDestinationAddImageAndMetadata(destination, try #require(context.makeImage()), metadata,
                                              [kCGImagePropertyOrientation: 6] as CFDictionary)
        let disparity: [CFString: Any] = [
            kCGImageAuxiliaryDataInfoData: Data(repeating: 0x3c, count: 24 * 24 * 2),
            kCGImageAuxiliaryDataInfoDataDescription: [kCGImagePropertyWidth: 24, kCGImagePropertyHeight: 24,
                                                       kCGImagePropertyBytesPerRow: 48, kCGImagePropertyPixelFormat: kCVPixelFormatType_DisparityFloat16],
            kCGImageAuxiliaryDataInfoMetadata: try customMetadata(auxCreator),
        ]
        CGImageDestinationAddAuxiliaryDataInfo(destination, kCGImageAuxiliaryDataTypeDisparity, disparity as CFDictionary)
        try #require(CGImageDestinationFinalize(destination))
    }

    @Test(arguments: [UTType.jpeg, .heic, .tiff])
    func photo(type: UTType) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("original").appendingPathExtension(try #require(type.preferredFilenameExtension))
        let space = try #require(CGColorSpace(name: CGColorSpace.displayP3))
        let context = try #require(CGContext(data: nil, width: 96, height: 64, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: space,
                                             bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(red: 0.3, green: 0.6, blue: 0.15, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: 96, height: 64))
        let image = try #require(context.makeImage())
        let destination = try #require(CGImageDestinationCreateWithURL(input as CFURL, type.identifier as CFString, 1, nil))
        let properties: [CFString: Any] = [
            kCGImagePropertyOrientation: 6,
            kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 59.3, kCGImagePropertyGPSLatitudeRef: "N",
                                            kCGImagePropertyGPSLongitude: 18.1, kCGImagePropertyGPSLongitudeRef: "E"],
            kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFMake: "Fixture Make", kCGImagePropertyTIFFModel: "Fixture Model"],
            kCGImagePropertyExifDictionary: [kCGImagePropertyExifUserComment: "Fixture Comment",
                                             kCGImagePropertyExifLensModel: "Fixture Lens"],
            kCGImagePropertyIPTCDictionary: [kCGImagePropertyIPTCCity: "Fixture City",
                                             kCGImagePropertyIPTCByline: ["Fixture Creator"]],
        ]
        CGImageDestinationAddImage(destination, image, properties as CFDictionary)
        try #require(CGImageDestinationFinalize(destination))

        let original = try readImage(input)
        try #require(original.properties[kCGImagePropertyGPSDictionary] != nil)
        let originalTIFF = try #require(original.properties[kCGImagePropertyTIFFDictionary] as? [CFString: Any])
        try #require(originalTIFF[kCGImagePropertyTIFFMake] as? String == "Fixture Make")
        try #require(originalTIFF[kCGImagePropertyTIFFModel] as? String == "Fixture Model")
        try #require(original.properties[kCGImagePropertyOrientation] as? Int == 6)
        let result = try await MetadataScrubber.scrub(input, type: type, into: directory)
        let outputURL = try #require(result).url
        let output = try readImage(outputURL)
        #expect(output.properties[kCGImagePropertyGPSDictionary] == nil)
        let tiff = output.properties[kCGImagePropertyTIFFDictionary] as? [CFString: Any]
        #expect(tiff?[kCGImagePropertyTIFFMake] == nil)
        #expect(tiff?[kCGImagePropertyTIFFModel] == nil)
        let exif = output.properties[kCGImagePropertyExifDictionary] as? [CFString: Any]
        #expect(exif?[kCGImagePropertyExifUserComment] == nil)
        #expect(exif?[kCGImagePropertyExifLensModel] == nil)
        #expect(output.properties[kCGImagePropertyIPTCDictionary] == nil)
        #expect(output.properties[kCGImagePropertyOrientation] as? Int == 6)
        #expect(output.properties[kCGImagePropertyProfileName] as? String == original.properties[kCGImagePropertyProfileName] as? String)
        #expect(output.properties[kCGImagePropertyPixelWidth] as? Int == 96)
        #expect(output.properties[kCGImagePropertyPixelHeight] as? Int == 64)
        try verifyRemovedBytes(["Fixture Make", "Fixture Model", "Fixture Comment", "Fixture Lens"], from: input, to: outputURL)
        if type == .jpeg || type == .heic {
            #expect(output.pixels == original.pixels)
        }
    }

    @Test func jpegEmbeddedThumbnail() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("original.jpg")
        let marker = "Private-Thumbnail-9210"
        let space = CGColorSpaceCreateDeviceRGB()
        let context = try #require(CGContext(data: nil, width: 96, height: 64, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: space,
                                             bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        let image = try #require(context.makeImage())
        let preview = try #require(image.cropping(to: CGRect(x: 0, y: 0, width: 16, height: 16)))
        let mainJPEG = try jpegData(image)
        var previewJPEG = try jpegData(preview)
        previewJPEG.insert(contentsOf: [0xff, 0xfe, 0, UInt8(marker.utf8.count + 2)] + Array(marker.utf8), at: 2)
        // Little-endian TIFF with an empty IFD0 and a preview in IFD1. The offset
        // and length tags describe the embedded JPEG relative to the TIFF header.
        var exif = Array("Exif\0\0".utf8)
        exif += [0x49, 0x49, 0x2a, 0, 8, 0, 0, 0, 0, 0, 14, 0, 0, 0]
        exif += [3, 0, 3, 1, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0]
        exif += [1, 2, 4, 0, 1, 0, 0, 0, 56, 0, 0, 0]
        exif += [2, 2, 4, 0, 1, 0, 0, 0, UInt8(truncatingIfNeeded: previewJPEG.count),
                 UInt8(truncatingIfNeeded: previewJPEG.count >> 8), 0, 0, 0, 0, 0, 0]
        exif += previewJPEG
        let segmentLength = exif.count + 2
        var fixture = mainJPEG
        fixture.insert(contentsOf: [0xff, 0xe1, UInt8(segmentLength >> 8), UInt8(truncatingIfNeeded: segmentLength)] + exif, at: 2)
        try fixture.write(to: input)

        let original = try readImage(input)
        try #require(original.properties[kCGImagePropertyPixelWidth] as? Int == 96)
        let result = try await MetadataScrubber.scrub(input, type: .jpeg, into: directory)
        let output = try #require(result).url
        try verifyRemovedBytes([marker], from: input, to: output)
        let outputBytes = try Data(contentsOf: output)
        #expect(outputBytes.range(of: previewJPEG) == nil)
        #expect(try readImage(output).properties[kCGImagePropertyPixelWidth] as? Int == 96)
    }

    private func jpegData(_ image: CGImage) throws -> Data {
        let bytes = NSMutableData()
        let destination = try #require(CGImageDestinationCreateWithData(bytes, UTType.jpeg.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(destination, image, nil)
        try #require(CGImageDestinationFinalize(destination))
        return bytes as Data
    }

    @Test(arguments: [UTType.rawImage, .webP, .avi])
    func unsupportedMediaFailsClosed(_ type: UTType) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("original.data")
        try Data("Private-Unsupported-Media-4488".utf8).write(to: input)
        await #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            try await MetadataScrubber.scrub(input, type: type, into: directory)
        }
    }

    @Test func unsupported() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("original.txt")
        let original = Data("Leave this alone.".utf8)
        try original.write(to: input)
        #expect(try await MetadataScrubber.scrub(input, type: .plainText, into: directory) == nil)
        #expect(try Data(contentsOf: input) == original)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["original.txt"])
    }

    @Test func pngText() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("original.png")
        let space = try #require(CGColorSpace(name: CGColorSpace.displayP3))
        let context = try #require(CGContext(data: nil, width: 24, height: 32, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: space,
                                             bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        context.setFillColor(red: 0.3, green: 0.6, blue: 0.15, alpha: 0.5)
        context.fill(CGRect(x: 0, y: 0, width: 24, height: 32))
        let destination = try #require(CGImageDestinationCreateWithURL(input as CFURL, UTType.png.identifier as CFString, 1, nil))
        let tags = [kCGImagePropertyPNGDictionary: [kCGImagePropertyPNGAuthor: "Fixture Author",
                                                   kCGImagePropertyPNGSoftware: "Fixture Software"]]
        let metadata = try customMetadata(xmpCreator)
        try #require(CGImageMetadataSetValueWithPath(metadata, nil, "fixture:aaaPadding" as CFString,
                                                     String(repeating: "p", count: 4096) as CFString))
        try #require(CGImageMetadataSetValueWithPath(metadata, nil, "fixture:userComment" as CFString,
                                                     "Private-PNG-Comment-7834" as CFString))
        CGImageDestinationAddImageAndMetadata(destination, try #require(context.makeImage()), metadata, tags as CFDictionary)
        try #require(CGImageDestinationFinalize(destination))

        let original = try readImage(input)
        let originalPNG = try #require(original.properties[kCGImagePropertyPNGDictionary] as? [CFString: Any])
        try #require(originalPNG[kCGImagePropertyPNGAuthor] as? String == "Fixture Author")
        let result = try await MetadataScrubber.scrub(input, type: .png, into: directory)
        let outputURL = try #require(result).url
        let output = try readImage(outputURL)
        try verifyRemovedBytes([xmpCreator, "Fixture Author", "Fixture Software", "Private-PNG-Comment-7834"], from: input, to: outputURL)
        let png = output.properties[kCGImagePropertyPNGDictionary] as? [CFString: Any]
        #expect(png?[kCGImagePropertyPNGAuthor] == nil)
        #expect(png?[kCGImagePropertyPNGSoftware] == nil)
        #expect(output.properties[kCGImagePropertyProfileName] as? String == original.properties[kCGImagePropertyProfileName] as? String)
        #expect(output.pixels == original.pixels)
    }

    @Test func unreadablePhotoOnlySealsWithOptOut() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("broken.jpg")
        let original = Data("invalid JPEG".utf8)
        try original.write(to: input)
        let outbox = try Outbox(directory: directory.appendingPathComponent("outbox"))
        let sealer = ShareSealer(pairing: try pairing(), outbox: outbox, folder: SenderLimits.defaultFolder)
        await #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            try await sealer.sealShare(fileAt: input, suggestedName: input.lastPathComponent,
                                       keepOriginalMetadata: false, scratch: directory)
        }
        #expect(outbox.items().isEmpty)
        let result = try await sealer.sealShare(fileAt: input, suggestedName: input.lastPathComponent,
                                               keepOriginalMetadata: true, scratch: directory)
        #expect(result.metadata == .kept)
        #expect(result.item.kind == .photo)
        #expect(result.item.sizeClass == SizeClass(bytes: Int64(original.count)))
    }

    @Test(arguments: [AVFileType.mov, .mp4, .m4v], [false, true])
    func movie(type: AVFileType, genericProviderType: Bool) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let ext = try #require(UTType(type.rawValue)?.preferredFilenameExtension)
        let fixture = directory.appendingPathComponent("fixture").appendingPathExtension(ext)
        try await writeMovie(fixture, type: type)
        let input = directory.appendingPathComponent("extensionless")
        try FileManager.default.copyItem(at: fixture, to: input)
        let original = AVURLAsset(url: fixture)
        let originalMetadata = try await original.load(.metadata)
        try #require(originalMetadata.contains { $0.commonKey == .commonKeyLocation })
        if type == .mov {
            // AVAssetWriter writes these QuickTime-specific keys to MOV.
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataMake })
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataModel })
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataSoftware })
        }
        let providerType: UTType? = genericProviderType ? .data : UTType(type.rawValue)
        let result = try await MetadataScrubber.scrub(input, type: providerType, into: directory)
        let outputURL = try #require(result).url
        #expect(outputURL.pathExtension == ext)
        let output = AVURLAsset(url: outputURL)
        switch type {
        case .mov:
            try verifyRemovedBytes(["+59.3000+018.1000/", "Fixture Make", "Fixture Model", "Fixture Software"],
                                   from: input, to: outputURL)
        default:
            // ISO media stores the location in a binary loci atom.
            try verifyRemovedBytes(["loci"], from: input, to: outputURL)
            if type == .m4v { try verifyRemovedBytes(["Fixture Make"], from: input, to: outputURL) }
        }
        let metadata = try await output.load(.metadata)
        #expect(!metadata.contains { $0.commonKey == .commonKeyLocation })
        #expect(!metadata.contains { $0.identifier == .quickTimeMetadataMake })
        #expect(!metadata.contains { $0.identifier == .quickTimeMetadataModel })
        #expect(!metadata.contains { $0.identifier == .quickTimeMetadataSoftware })
        let before = try await original.loadTracks(withMediaType: .video)
        let after = try await output.loadTracks(withMediaType: .video)
        try #require(before.count == 1 && after.count == 1)
        #expect(try await after[0].load(.preferredTransform) == before[0].load(.preferredTransform))
        let originalNonSEI = try videoSamples(original, track: before[0]).map {
            try MetadataScrubber.stripSEIFromSampleBytes($0, codec: .h264, nalLengthSize: 4).cleaned
        }
        let scrubbedSamples = try videoSamples(output, track: after[0])
        #expect(scrubbedSamples == originalNonSEI)
        for sample in scrubbedSamples {
            #expect(try MetadataScrubber.stripSEIFromSampleBytes(sample, codec: .h264, nalLengthSize: 4).strippedCount == 0)
        }
    }

    // MARK: R3-06: Video H.264 & HEVC SEI NAL unit stripping

    @Test func stripSEIFromSampleBytesHandlesH264AndHEVCAndRejectsMalformed() throws {
        // H.264: [SEI type 6][IDR slice type 5][SEI type 6]
        let h264SEI = Data([0x06, 0x05, 0x04]) + Data("H264-Canary".utf8)
        let h264Slice = Data([0x65, 0x88, 0x84, 0x21])
        func lengthPrefixed(_ payload: Data) -> Data {
            var d = Data([
                UInt8((payload.count >> 24) & 0xFF),
                UInt8((payload.count >> 16) & 0xFF),
                UInt8((payload.count >> 8) & 0xFF),
                UInt8(payload.count & 0xFF),
            ])
            d.append(payload)
            return d
        }
        let h264Sample = lengthPrefixed(h264SEI) + lengthPrefixed(h264Slice) + lengthPrefixed(h264SEI)
        let h264Result = try MetadataScrubber.stripSEIFromSampleBytes(h264Sample, codec: .h264, nalLengthSize: 4)
        #expect(h264Result.strippedCount == 2)
        #expect(h264Result.cleaned == lengthPrefixed(h264Slice))

        // HEVC: [PREFIX_SEI type 39 = 0x4E 0x01][IDR slice type 19 = 0x26 0x01][SUFFIX_SEI type 40 = 0x50 0x01]
        let hevcPrefixSEI = Data([39 << 1, 0x01]) + Data("HEVC-Prefix-Canary".utf8)
        let hevcSlice = Data([19 << 1, 0x01, 0xAA, 0xBB])
        let hevcSuffixSEI = Data([40 << 1, 0x01]) + Data("HEVC-Suffix-Canary".utf8)
        let hevcSample = lengthPrefixed(hevcPrefixSEI) + lengthPrefixed(hevcSlice) + lengthPrefixed(hevcSuffixSEI)
        let hevcResult = try MetadataScrubber.stripSEIFromSampleBytes(hevcSample, codec: .hevc, nalLengthSize: 4)
        #expect(hevcResult.strippedCount == 2)
        #expect(hevcResult.cleaned == lengthPrefixed(hevcSlice))

        // Malformed NAL length fails closed.
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try MetadataScrubber.stripSEIFromSampleBytes(Data([0, 0, 0, 99, 0x65]), codec: .h264, nalLengthSize: 4)
        }
        // Forbidden zero bit set fails closed.
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try MetadataScrubber.stripSEIFromSampleBytes(lengthPrefixed(Data([0x85, 0x01])), codec: .h264, nalLengthSize: 4)
        }
    }

    @Test(arguments: [AVVideoCodecType.h264, .hevc])
    func videoSEICanaryIsStripped(codec: AVVideoCodecType) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let baseURL = directory.appendingPathComponent("base.mov")
        try await writeMovie(baseURL, type: .mov, codec: codec)

        let canary = codec == .h264 ? "Private-H264-SEI-Canary-9001" : "Private-HEVC-SEI-Canary-9002"
        let injectedURL = directory.appendingPathComponent("with-sei.mov")
        try await injectSEICanary(from: baseURL, to: injectedURL, codec: codec, canary: canary)

        // Confirm the fixture actually carries the SEI canary in its compressed video stream.
        let rawFixture = try Data(contentsOf: injectedURL)
        try #require(rawFixture.range(of: Data(canary.utf8)) != nil, "Fixture must contain SEI canary")

        let result = try await MetadataScrubber.scrub(injectedURL, type: .quickTimeMovie, into: directory)
        let outputURL = try #require(result).url
        try verifyRemovedBytes([canary, "+59.3000+018.1000/", "Fixture Make"], from: injectedURL, to: outputURL)

        let scrubbedAsset = AVURLAsset(url: outputURL)
        let tracks = try await scrubbedAsset.loadTracks(withMediaType: .video)
        try #require(tracks.count == 1)
        let samples = try videoSamples(scrubbedAsset, track: tracks[0])
        try #require(!samples.isEmpty)
        let filterCodec: MetadataScrubber.VideoCodec = codec == .h264 ? .h264 : .hevc
        for sample in samples {
            #expect(try MetadataScrubber.stripSEIFromSampleBytes(sample, codec: filterCodec, nalLengthSize: 4).strippedCount == 0)
        }
    }

    // MARK: R3-07: Unconditional container sniffing, leading atoms, and consistent .m4a handling

    @Test func videoWithGenericBinExtensionIsUnconditionallySniffedAndScrubbed() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let mov = directory.appendingPathComponent("fixture.mov")
        try await writeMovie(mov, type: .mov)
        let renamed = directory.appendingPathComponent("disguised.bin")
        try FileManager.default.copyItem(at: mov, to: renamed)

        let binType = UTType(filenameExtension: "bin")
        let result = try await MetadataScrubber.scrub(renamed, type: binType, into: directory)
        let outputURL = try #require(result).url
        try verifyRemovedBytes(["+59.3000+018.1000/", "Fixture Make", "Fixture Model", "Fixture Software"],
                               from: renamed, to: outputURL)
    }

    @Test(arguments: ["free", "skip", "wide", "pnot"])
    func extensionlessQuickTimeWithLeadingAtomIsSniffedAndScrubbed(leadingAtom: String) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let mov = directory.appendingPathComponent("fixture.mov")
        try await writeMovie(mov, type: .mov)
        let originalBytes = try Data(contentsOf: mov)

        // Prepend a valid 16-byte leading atom (free/skip/wide/pnot) and shift 32-bit stco offsets if needed,
        // OR verify sniffing + fail-closed/scrub behavior. Note: shifting stco lets AVFoundation open the valid QuickTime file.
        let leading = Data([0, 0, 0, 16]) + Data(leadingAtom.utf8) + Data(repeating: 0, count: 8)
        let prefixedBytes = shiftSTCOOffsets(in: originalBytes, by: leading.count)
        let input = directory.appendingPathComponent("extensionless-\(leadingAtom)")
        try (leading + prefixedBytes).write(to: input)

        // Sniffer must recognize this as QuickTime (never return nil/.unsupported).
        #expect(try MetadataScrubber.needsScrubbing(input, type: .data) == true)
        let result = try await MetadataScrubber.scrub(input, type: .data, into: directory)
        let outputURL = try #require(result).url
        try verifyRemovedBytes(["+59.3000+018.1000/", "Fixture Make"], from: input, to: outputURL)
    }

    @Test(arguments: ["memo.m4a", "extensionless", "memo.bin"])
    func m4aAudioIsHandledConsistentlyAcrossExtensions(filename: String) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let baseM4A = directory.appendingPathComponent("source.m4a")
        try await writeM4A(baseM4A)
        let input = directory.appendingPathComponent(filename)
        try FileManager.default.copyItem(at: baseM4A, to: input)

        let declared: UTType? = filename.hasSuffix(".m4a") ? .mpeg4Audio : UTType(filenameExtension: input.pathExtension)
        #expect(try MetadataScrubber.needsScrubbing(input, type: declared) == true)
        let origMeta = try await AVURLAsset(url: baseM4A).load(.metadata)
        try #require(origMeta.contains { $0.commonKey == .commonKeyTitle })
        let result = try await MetadataScrubber.scrub(input, type: declared, into: directory)
        let outputURL = try #require(result).url
        #expect(outputURL.pathExtension == "m4a")
        try verifyRemovedBytes(["Fixture Voice Memo"], from: input, to: outputURL)
        let outAsset = AVURLAsset(url: outputURL)
        let outMeta = try await outAsset.load(.metadata)
        #expect(!outMeta.contains { $0.commonKey == .commonKeyTitle })
        #expect(!outMeta.contains { $0.commonKey == .commonKeyLocation })
        let audioTracks = try await outAsset.loadTracks(withMediaType: .audio)
        #expect(audioTracks.count == 1)
    }

    // MARK: R3-08: ICC descriptive tag stripping & tightened HEIC colr validation

    @Test(arguments: [UTType.jpeg, .png, .tiff, .heic])
    func customICCCanaryIsStrippedAcrossImageFormats(type: UTType) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let descCanary = "Secret-Display-Monitor-Canary-8801"
        let cprtCanary = "Secret-Copyright-Canary-8802"
        let customICC = try makeCustomICCProfile(desc: descCanary, cprt: cprtCanary)
        let customSpace = try #require(CGColorSpace(iccData: customICC as CFData))

        let context = try #require(CGContext(data: nil, width: 64, height: 48, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: customSpace,
                                             bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(red: 0.25, green: 0.55, blue: 0.75, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: 64, height: 48))
        let image = try #require(context.makeImage())

        let ext = try #require(type.preferredFilenameExtension)
        let input = directory.appendingPathComponent("custom-icc").appendingPathExtension(ext)
        let dest = try #require(CGImageDestinationCreateWithURL(input as CFURL, type.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(dest, image, nil)
        try #require(CGImageDestinationFinalize(dest))

        let origSrc = try #require(CGImageSourceCreateWithURL(input as CFURL, nil))
        let origImg = try #require(CGImageSourceCreateImageAtIndex(origSrc, 0, nil))
        let origICC = try #require(origImg.colorSpace?.copyICCData() as Data?)
        try #require(origICC.range(of: Data(descCanary.utf8)) != nil || origICC.range(of: utf16BE(descCanary)) != nil,
                     "Fixture for \(ext) must contain custom ICC canary")

        let result = try await MetadataScrubber.scrub(input, type: type, into: directory)
        let outputURL = try #require(result).url
        let rawOut = try Data(contentsOf: outputURL)
        #expect(rawOut.range(of: Data(descCanary.utf8)) == nil && rawOut.range(of: utf16BE(descCanary)) == nil)
        #expect(rawOut.range(of: Data(cprtCanary.utf8)) == nil && rawOut.range(of: utf16BE(cprtCanary)) == nil)

        let outSrc = try #require(CGImageSourceCreateWithURL(outputURL as CFURL, nil))
        let outImg = try #require(CGImageSourceCreateImageAtIndex(outSrc, 0, nil))
        if let outICC = outImg.colorSpace?.copyICCData() as Data? {
            #expect(ICCSanitizer.isCleanEncoderOutput(outICC))
            #expect(outICC.range(of: Data(descCanary.utf8)) == nil && outICC.range(of: utf16BE(descCanary)) == nil)
            #expect(outICC.range(of: Data(cprtCanary.utf8)) == nil && outICC.range(of: utf16BE(cprtCanary)) == nil)
        }

        let decoded = try readImage(outputURL)
        #expect(decoded.properties[kCGImagePropertyPixelWidth] as? Int == 64)
        #expect(decoded.properties[kCGImagePropertyPixelHeight] as? Int == 48)
    }

    @Test func fullResolutionHEICStripsCustomICCAndRejectsSmuggledColrBytes() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let descCanary = "Secret-HEIC-Monitor-8811"
        let cprtCanary = "Secret-HEIC-Cprt-8812"
        let customICC = try makeCustomICCProfile(desc: descCanary, cprt: cprtCanary)
        let customSpace = try #require(CGColorSpace(iccData: customICC as CFData))

        let input = directory.appendingPathComponent("large-custom.heic")
        try writeFullResolutionHEIC(input, width: 5712, height: 4284, colorSpace: customSpace)
        let rawIn = try Data(contentsOf: input)
        try #require(rawIn.range(of: Data(descCanary.utf8)) != nil || rawIn.range(of: utf16BE(descCanary)) != nil)

        let result = try await MetadataScrubber.scrub(input, type: .heic, into: directory)
        let outputURL = try #require(result).url
        let rawOut = try Data(contentsOf: outputURL)
        #expect(rawOut.range(of: Data(descCanary.utf8)) == nil && rawOut.range(of: utf16BE(descCanary)) == nil)
        #expect(rawOut.range(of: Data(cprtCanary.utf8)) == nil && rawOut.range(of: utf16BE(cprtCanary)) == nil)
        #expect(HEICRewriter.hasCleanColorProfiles(at: outputURL))

        // Now corrupt the ICC reserved bytes (100..<128) in the input HEIC's colr box and verify HEICRewriter fails closed.
        var tampered = rawIn
        let acsp = try #require(tampered.range(of: Data("acsp".utf8)))
        let reservedOffset = acsp.lowerBound - 36 + 100
        tampered[reservedOffset] = 0x42
        let tamperedInput = directory.appendingPathComponent("tampered-colr.heic")
        try tampered.write(to: tamperedInput)
        let tamperedOut = directory.appendingPathComponent("tampered-out.heic")
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            try HEICRewriter.rewrite(tamperedInput, to: tamperedOut)
        }
    }

    @Test func iccSanitizerRejectsUnreferencedGapBytesAndInvalidStructures() throws {
        let base = try makeCustomICCProfile(desc: "Test", cprt: "Test")
        // Valid custom profile sanitizes cleanly and passes isClean.
        let clean = try ICCSanitizer.sanitize(base)
        #expect(ICCSanitizer.isClean(clean))
        #expect(!ICCSanitizer.isClean(base))

        // Appending unreferenced smuggled bytes (updating declared profile size) must be rejected.
        var smuggled = base
        let payload = Data("SMUGGLED-UNREFERENCED-BYTES-1234".utf8)
        smuggled.append(payload)
        let newLen = smuggled.count
        smuggled[0] = UInt8((newLen >> 24) & 0xFF)
        smuggled[1] = UInt8((newLen >> 16) & 0xFF)
        smuggled[2] = UInt8((newLen >> 8) & 0xFF)
        smuggled[3] = UInt8(newLen & 0xFF)
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try ICCSanitizer.sanitize(smuggled)
        }

        // Non-zero reserved header byte must be rejected.
        var badReserved = base
        badReserved[110] = 0x01
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try ICCSanitizer.sanitize(badReserved)
        }
    }

    @Test func aSystemProfileWithOtherHeaderAndTextMapsBackToTheSystemBytes() throws {
        // Another OS version's Display P3 (or a camera's copy) differs in header and text, not in colour math.
        let p3 = try #require(CGColorSpace(name: CGColorSpace.displayP3)?.copyICCData() as Data?)
        var variant = p3
        variant.replaceSubrange(24..<36, with: [0x07, 0xe3, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5])   // creation date
        variant.replaceSubrange(80..<84, with: "TEST".utf8)                                  // creator
        #expect(!ICCSanitizer.isClean(variant))
        #expect(try ICCSanitizer.sanitize(variant) == p3)
        // A custom profile (perturbed primaries) is rebuilt, not mapped.
        let custom = try makeCustomICCProfile(desc: "Custom", cprt: "Custom")
        let rebuilt = try ICCSanitizer.sanitize(custom)
        #expect(!ICCSanitizer.canonicalProfiles.contains(rebuilt))
        #expect(ICCSanitizer.isClean(rebuilt))
    }

    @Test func encoderOutputCheckAcceptsOnlyAppleStampsAndGenericText() throws {
        let clean = try ICCSanitizer.sanitize(try makeCustomICCProfile(desc: "X", cprt: "Y"))
        #expect(ICCSanitizer.isCleanEncoderOutput(clean))
        // What CoreGraphics writes for PNG: Apple's stamps and a timestamp in the header.
        var stamped = clean
        stamped.replaceSubrange(4..<8, with: "appl".utf8)
        stamped.replaceSubrange(24..<36, with: [0x07, 0xea, 0, 12, 0, 12, 0, 13, 0, 18, 0, 33])
        stamped.replaceSubrange(40..<44, with: "APPL".utf8)
        stamped.replaceSubrange(48..<52, with: "APPL".utf8)
        stamped.replaceSubrange(80..<84, with: "appl".utf8)
        #expect(!ICCSanitizer.isClean(stamped))
        #expect(ICCSanitizer.isCleanEncoderOutput(stamped))
        // A device model, another manufacturer or a custom profile's text is still refused.
        var model = stamped
        model.replaceSubrange(52..<56, with: "U27Q".utf8)
        #expect(!ICCSanitizer.isCleanEncoderOutput(model))
        var maker = stamped
        maker.replaceSubrange(48..<52, with: "DELL".utf8)
        #expect(!ICCSanitizer.isCleanEncoderOutput(maker))
        #expect(!ICCSanitizer.isCleanEncoderOutput(try makeCustomICCProfile(desc: "Monitor", cprt: "Copyright Apple Inc., 2026")))
    }

    // MARK: R3-09: No full-size thumbnail decode for JPEG

    @Test func large48MPJPEGScrubsWithoutFullSizeThumbnailDecode() async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        // Build a 48 MP (8064x6048) solid-color JPEG (compresses to < 1 MB on disk, ~192 MB if decoded to RGBA).
        let width = 8064, height = 6048
        let input = directory.appendingPathComponent("48mp.jpg")
        try autoreleasepool {
            let space = try #require(CGColorSpace(name: CGColorSpace.sRGB))
            let ctx = try #require(CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
                                             bytesPerRow: 0, space: space,
                                             bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
            ctx.setFillColor(red: 0.2, green: 0.4, blue: 0.6, alpha: 1)
            ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
            let dest = try #require(CGImageDestinationCreateWithURL(input as CFURL, UTType.jpeg.identifier as CFString, 1, nil))
            let props: [CFString: Any] = [
                kCGImageDestinationLossyCompressionQuality: 0.5,
                kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFMake: "48MP-Camera-Make"],
            ]
            CGImageDestinationAddImage(dest, try #require(ctx.makeImage()), props as CFDictionary)
            try #require(CGImageDestinationFinalize(dest))
        }

        let result = try await MetadataScrubber.scrub(input, type: .jpeg, into: directory)
        let outputURL = try #require(result).url
        try verifyRemovedBytes(["48MP-Camera-Make"], from: input, to: outputURL)
        let src = try #require(CGImageSourceCreateWithURL(outputURL as CFURL, nil))
        let props = try #require(CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any])
        #expect(props[kCGImagePropertyPixelWidth] as? Int == width)
        #expect(props[kCGImagePropertyPixelHeight] as? Int == height)
    }

    private func makeDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        return directory
    }

    private func readImage(_ url: URL) throws -> (properties: [CFString: Any], pixels: Data) {
        let source = try #require(CGImageSourceCreateWithURL(url as CFURL, nil))
        let properties = try #require(CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any])
        let image = try #require(CGImageSourceCreateImageAtIndex(source, 0, nil))
        let pixels = try #require(image.dataProvider?.data)
        return (properties, pixels as Data)
    }

    private func writeMovie(_ url: URL, type: AVFileType, codec: AVVideoCodecType = .h264) async throws {
        let writer = try AVAssetWriter(outputURL: url, fileType: type)
        let keys: [(AVMetadataIdentifier, String)] = [
            (.quickTimeMetadataLocationISO6709, "+59.3000+018.1000/"),
            (.quickTimeMetadataMake, "Fixture Make"),
            (.quickTimeMetadataModel, "Fixture Model"),
            (.quickTimeMetadataSoftware, "Fixture Software"),
        ]
        writer.metadata = keys.map { identifier, value in
            let item = AVMutableMetadataItem()
            item.identifier = identifier
            item.value = value as NSString
            item.dataType = kCMMetadataBaseDataType_UTF8 as String
            return item
        }
        let track = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: codec, AVVideoWidthKey: 96, AVVideoHeightKey: 64,
        ])
        track.transform = CGAffineTransform(rotationAngle: .pi / 2)
        let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: track, sourcePixelBufferAttributes: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: 96,
            kCVPixelBufferHeightKey as String: 64,
        ])
        writer.add(track)
        try #require(writer.startWriting())
        writer.startSession(atSourceTime: .zero)
        let pool = try #require(adaptor.pixelBufferPool)
        var buffer: CVPixelBuffer?
        try #require(CVPixelBufferPoolCreatePixelBuffer(nil, pool, &buffer) == kCVReturnSuccess)
        let frame = try #require(buffer)
        CVPixelBufferLockBaseAddress(frame, [])
        if let base = CVPixelBufferGetBaseAddress(frame) { memset(base, 0, CVPixelBufferGetDataSize(frame)) }
        CVPixelBufferUnlockBaseAddress(frame, [])
        try #require(adaptor.append(frame, withPresentationTime: .zero))
        try #require(adaptor.append(frame, withPresentationTime: CMTime(value: 1, timescale: 24)))
        track.markAsFinished()
        await writer.finishWriting()
        try #require(writer.status == .completed)
    }

    private func videoSamples(_ asset: AVAsset, track: AVAssetTrack) throws -> [Data] {
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: track, outputSettings: nil)
        reader.add(output)
        try #require(reader.startReading())
        var samples: [Data] = []
        while let sample = output.copyNextSampleBuffer() {
            guard let bytes = CMSampleBufferGetDataBuffer(sample) else { continue }
            var data = Data(count: CMBlockBufferGetDataLength(bytes))
            let status = data.withUnsafeMutableBytes { raw -> OSStatus in
                guard let base = raw.baseAddress else { return -1 }
                return CMBlockBufferCopyDataBytes(bytes, atOffset: 0, dataLength: raw.count, destination: base)
            }
            try #require(status == kCMBlockBufferNoErr)
            samples.append(data)
        }
        try #require(reader.status == .completed)
        try #require(!samples.isEmpty)
        return samples
    }

    /// Rewrites a video file while prepending an H.264 (type 6) or HEVC (type 39) SEI user_data_unregistered NAL
    /// carrying `canary` into the first compressed video sample.
    private func injectSEICanary(from sourceURL: URL, to destURL: URL, codec: AVVideoCodecType, canary: String) async throws {
        let asset = AVURLAsset(url: sourceURL)
        let videoTrack = try #require(try await asset.loadTracks(withMediaType: .video).first)
        let formats = try await videoTrack.load(.formatDescriptions)
        let formatDesc = try #require(formats.first)
        let metadata = try await asset.load(.metadata)
        let transform = try await videoTrack.load(.preferredTransform)
        let timescale = try await videoTrack.load(.naturalTimeScale)

        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: videoTrack, outputSettings: nil)
        reader.add(output)

        let writer = try AVAssetWriter(outputURL: destURL, fileType: .mov)
        writer.metadata = metadata
        let input = AVAssetWriterInput(mediaType: .video, outputSettings: nil, sourceFormatHint: formatDesc)
        input.transform = transform
        input.mediaTimeScale = timescale
        writer.add(input)

        try #require(reader.startReading())
        try #require(writer.startWriting())
        writer.startSession(atSourceTime: .zero)

        let seiNAL: Data
        let uuid = Data(repeating: 0x42, count: 16)
        let payloadBody = uuid + Data(canary.utf8)
        if codec == .h264 {
            // H.264 NAL type 6 (SEI), payloadType 5 (user_data_unregistered), payloadSize, payload, rbsp_trailing_bits
            var nal = Data([0x06, 0x05, UInt8(payloadBody.count)])
            nal.append(payloadBody)
            nal.append(0x80)
            seiNAL = nal
        } else {
            // HEVC NAL type 39 (PREFIX_SEI_NUT): 2-byte header (39<<1, 1) + SEI payload
            var nal = Data([UInt8(39 << 1), 0x01, 0x05, UInt8(payloadBody.count)])
            nal.append(payloadBody)
            nal.append(0x80)
            seiNAL = nal
        }
        var prefixedSEI = Data([
            UInt8((seiNAL.count >> 24) & 0xFF),
            UInt8((seiNAL.count >> 16) & 0xFF),
            UInt8((seiNAL.count >> 8) & 0xFF),
            UInt8(seiNAL.count & 0xFF),
        ])
        prefixedSEI.append(seiNAL)

        var injected = false
        while let sample = output.copyNextSampleBuffer() {
            let toAppend: CMSampleBuffer
            if !injected, let block = CMSampleBufferGetDataBuffer(sample) {
                injected = true
                let len = CMBlockBufferGetDataLength(block)
                var raw = Data(count: len)
                _ = raw.withUnsafeMutableBytes { CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: len, destination: $0.baseAddress!) }
                let combined = prefixedSEI + raw
                var newBlock: CMBlockBuffer?
                try #require(CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil,
                                                                blockLength: combined.count, blockAllocator: kCFAllocatorDefault,
                                                                customBlockSource: nil, offsetToData: 0,
                                                                dataLength: combined.count, flags: 0, blockBufferOut: &newBlock) == kCMBlockBufferNoErr)
                let blk = try #require(newBlock)
                _ = combined.withUnsafeBytes { CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: blk, offsetIntoDestination: 0, dataLength: combined.count) }
                var timing = CMSampleTimingInfo()
                try #require(CMSampleBufferGetSampleTimingInfo(sample, at: 0, timingInfoOut: &timing) == noErr)
                var size = combined.count
                var newSB: CMSampleBuffer?
                try #require(CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: blk,
                                                       formatDescription: formatDesc, sampleCount: 1,
                                                       sampleTimingEntryCount: 1, sampleTimingArray: &timing,
                                                       sampleSizeEntryCount: 1, sampleSizeArray: &size,
                                                       sampleBufferOut: &newSB) == noErr)
                toAppend = try #require(newSB)
            } else {
                toAppend = sample
            }
            var waited = 0
            while !input.isReadyForMoreMediaData {
                try #require(writer.status == .writing, "writer failed: \(String(describing: writer.error))")
                waited += 1
                try #require(waited < 500, "writer input timed out waiting for ready")
                try await Task.sleep(nanoseconds: 2_000_000)
            }
            try #require(input.append(toAppend), "append failed: \(String(describing: writer.error))")
        }
        input.markAsFinished()
        await writer.finishWriting()
        try #require(writer.status == .completed)
    }

    private func writeM4A(_ url: URL) async throws {
        let writer = try AVAssetWriter(outputURL: url, fileType: .m4a)
        let items: [(AVMetadataIdentifier, String)] = [
            (.quickTimeMetadataLocationISO6709, "+59.3000+018.1000/"),
            (.commonIdentifierTitle, "Fixture Voice Memo"),
        ]
        writer.metadata = items.map { id, val in
            let item = AVMutableMetadataItem()
            item.identifier = id
            item.value = val as NSString
            item.dataType = kCMMetadataBaseDataType_UTF8 as String
            return item
        }
        let input = AVAssetWriterInput(mediaType: .audio, outputSettings: [
            AVFormatIDKey: kAudioFormatMPEG4AAC,
            AVSampleRateKey: 44_100,
            AVNumberOfChannelsKey: 1,
            AVEncoderBitRateKey: 64_000,
        ])
        writer.add(input)
        try #require(writer.startWriting())
        writer.startSession(atSourceTime: .zero)

        var asbd = AudioStreamBasicDescription(
            mSampleRate: 44_100, mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
            mBytesPerPacket: 2, mFramesPerPacket: 1, mBytesPerFrame: 2,
            mChannelsPerFrame: 1, mBitsPerChannel: 16, mReserved: 0
        )
        var fmt: CMAudioFormatDescription?
        try #require(CMAudioFormatDescriptionCreate(allocator: kCFAllocatorDefault, asbd: &asbd,
                                                    layoutSize: 0, layout: nil, magicCookieSize: 0,
                                                    magicCookie: nil, extensions: nil, formatDescriptionOut: &fmt) == noErr)
        let formatDesc = try #require(fmt)
        let frames = 2048
        let byteLen = frames * 2
        var block: CMBlockBuffer?
        try #require(CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil,
                                                        blockLength: byteLen, blockAllocator: kCFAllocatorDefault,
                                                        customBlockSource: nil, offsetToData: 0, dataLength: byteLen,
                                                        flags: 0, blockBufferOut: &block) == kCMBlockBufferNoErr)
        let blk = try #require(block)
        let silence = Data(repeating: 0, count: byteLen)
        _ = silence.withUnsafeBytes { CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: blk, offsetIntoDestination: 0, dataLength: byteLen) }
        var timing = CMSampleTimingInfo(duration: CMTime(value: 1, timescale: 44_100),
                                        presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
        var sb: CMSampleBuffer?
        try #require(CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: blk,
                                               formatDescription: formatDesc, sampleCount: frames,
                                               sampleTimingEntryCount: 1, sampleTimingArray: &timing,
                                               sampleSizeEntryCount: 0, sampleSizeArray: nil,
                                               sampleBufferOut: &sb) == noErr)
        try #require(input.append(try #require(sb)))
        input.markAsFinished()
        await writer.finishWriting()
        try #require(writer.status == .completed)
    }

    /// Shifts every 32-bit chunk offset in `stco` atoms by `delta` so prepending a leading atom keeps the QuickTime movie valid.
    private func shiftSTCOOffsets(in data: Data, by delta: Int) -> Data {
        var out = data
        var searchStart = out.startIndex
        while let r = out.range(of: Data("stco".utf8), in: searchStart..<out.endIndex) {
            let countOffset = r.upperBound + 4
            if countOffset + 4 <= out.endIndex {
                let count = Int(out[countOffset]) << 24 | Int(out[countOffset + 1]) << 16 |
                    Int(out[countOffset + 2]) << 8 | Int(out[countOffset + 3])
                if count > 0, countOffset + 4 + count * 4 <= out.endIndex {
                    for i in 0..<count {
                        let off = countOffset + 4 + i * 4
                        let v = UInt32(out[off]) << 24 | UInt32(out[off + 1]) << 16 |
                            UInt32(out[off + 2]) << 8 | UInt32(out[off + 3])
                        let shifted = v &+ UInt32(delta)
                        out[off] = UInt8((shifted >> 24) & 0xFF)
                        out[off + 1] = UInt8((shifted >> 16) & 0xFF)
                        out[off + 2] = UInt8((shifted >> 8) & 0xFF)
                        out[off + 3] = UInt8(shifted & 0xFF)
                    }
                }
            }
            searchStart = r.upperBound
        }
        return out
    }

    /// Builds a valid ICC v4 RGB profile (from sRGB color math) with custom `desc`, `cprt`, and header maker/creator strings.
    private func makeCustomICCProfile(desc: String, cprt: String) throws -> Data {
        let base = try #require(CGColorSpace(name: CGColorSpace.sRGB)?.copyICCData() as Data?)
        let clean = try ICCSanitizer.sanitize(base)
        // Extract the color-math tags from sRGB and rebuild with custom mluc desc + cprt + identifying header fields.
        let tagCount = Int(clean[128]) << 24 | Int(clean[129]) << 16 | Int(clean[130]) << 8 | Int(clean[131])
        var tags: [(String, Data)] = [
            ("desc", makeMLUC(desc)),
            ("cprt", makeMLUC(cprt)),
        ]
        for i in 0..<tagCount {
            let b = 132 + i * 12
            let sig = String(decoding: clean[b..<(b + 4)], as: UTF8.self)
            guard sig != "desc" && sig != "cprt" else { continue }
            let off = Int(clean[b + 4]) << 24 | Int(clean[b + 5]) << 16 | Int(clean[b + 6]) << 8 | Int(clean[b + 7])
            let sz = Int(clean[b + 8]) << 24 | Int(clean[b + 9]) << 16 | Int(clean[b + 10]) << 8 | Int(clean[b + 11])
            var payload = Data(clean[off..<(off + sz)])
            if sig == "rXYZ", payload.count >= 12 {
                // Perturb red X primary slightly so ImageIO treats this as a custom display profile
                // instead of collapsing it to a canonical sRGB/nclx tag on PNG and HEIC.
                let x = UInt32(payload[8]) << 24 | UInt32(payload[9]) << 16 | UInt32(payload[10]) << 8 | UInt32(payload[11])
                let tweaked = x &+ 0x0400
                payload[8] = UInt8((tweaked >> 24) & 0xFF)
                payload[9] = UInt8((tweaked >> 16) & 0xFF)
                payload[10] = UInt8((tweaked >> 8) & 0xFF)
                payload[11] = UInt8(tweaked & 0xFF)
            }
            tags.append((sig, payload))
        }
        var header = Data(clean[0..<128])
        header.replaceSubrange(4..<8, with: "TEST".utf8)   // CMM
        header.replaceSubrange(48..<52, with: "DELL".utf8) // manufacturer
        header.replaceSubrange(52..<56, with: "U27Q".utf8) // model
        header.replaceSubrange(80..<84, with: "PHOT".utf8) // creator
        let tableSize = 4 + tags.count * 12
        var table = Data([UInt8((tags.count >> 24) & 0xFF), UInt8((tags.count >> 16) & 0xFF),
                          UInt8((tags.count >> 8) & 0xFF), UInt8(tags.count & 0xFF)])
        var body = Data()
        for (sig, payload) in tags {
            let absOff = 128 + tableSize + body.count
            table.append(contentsOf: sig.utf8)
            table.append(contentsOf: [UInt8((absOff >> 24) & 0xFF), UInt8((absOff >> 16) & 0xFF),
                                      UInt8((absOff >> 8) & 0xFF), UInt8(absOff & 0xFF)])
            table.append(contentsOf: [UInt8((payload.count >> 24) & 0xFF), UInt8((payload.count >> 16) & 0xFF),
                                      UInt8((payload.count >> 8) & 0xFF), UInt8(payload.count & 0xFF)])
            body.append(payload)
            let rem = body.count % 4
            if rem != 0 { body.append(Data(repeating: 0, count: 4 - rem)) }
        }
        let total = 128 + tableSize + body.count
        header.replaceSubrange(0..<4, with: [UInt8((total >> 24) & 0xFF), UInt8((total >> 16) & 0xFF),
                                             UInt8((total >> 8) & 0xFF), UInt8(total & 0xFF)])
        return header + table + body
    }

    private func makeMLUC(_ s: String) -> Data {
        let utf16 = utf16BE(s)
        var d = Data("mluc".utf8)
        d.append(Data(repeating: 0, count: 4))
        d.append(contentsOf: [0, 0, 0, 1, 0, 0, 0, 12])
        d.append(contentsOf: "enUS".utf8)
        d.append(contentsOf: [UInt8((utf16.count >> 24) & 0xFF), UInt8((utf16.count >> 16) & 0xFF),
                              UInt8((utf16.count >> 8) & 0xFF), UInt8(utf16.count & 0xFF)])
        d.append(contentsOf: [0, 0, 0, 28])
        d.append(utf16)
        return d
    }

    private func utf16BE(_ s: String) -> Data {
        Data(s.utf16.flatMap { [UInt8($0 >> 8), UInt8($0 & 0xFF)] })
    }
}
