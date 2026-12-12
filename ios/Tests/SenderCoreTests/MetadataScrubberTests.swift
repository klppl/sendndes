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

    private func writeFullResolutionHEIC(_ url: URL, width: Int, height: Int) throws {
        let space = try #require(CGColorSpace(name: CGColorSpace.displayP3))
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
        #expect(result.item.size == Int64(original.count))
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
        #expect(try videoSamples(output, track: after[0]) == videoSamples(original, track: before[0]))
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

    private func writeMovie(_ url: URL, type: AVFileType) async throws {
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
            AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: 96, AVVideoHeightKey: 64,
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
}
