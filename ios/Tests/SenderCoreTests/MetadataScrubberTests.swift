@preconcurrency import AVFoundation
import CoreGraphics
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import SenderCore

struct MetadataScrubberTests {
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
        let output = try readImage(#require(result))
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
        if type == .jpeg || type == .heic {
            #expect(output.pixels == original.pixels)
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
        CGImageDestinationAddImage(destination, try #require(context.makeImage()), tags as CFDictionary)
        try #require(CGImageDestinationFinalize(destination))

        let original = try readImage(input)
        let originalPNG = try #require(original.properties[kCGImagePropertyPNGDictionary] as? [CFString: Any])
        try #require(originalPNG[kCGImagePropertyPNGAuthor] as? String == "Fixture Author")
        let result = try await MetadataScrubber.scrub(input, type: .png, into: directory)
        let output = try readImage(#require(result))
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

    @Test(arguments: [AVFileType.mov, .mp4, .m4v])
    func movie(type: AVFileType) async throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let ext = try #require(UTType(type.rawValue)?.preferredFilenameExtension)
        let input = directory.appendingPathComponent("original").appendingPathExtension(ext)
        try await writeMovie(input, type: type)
        let original = AVURLAsset(url: input)
        let originalMetadata = try await original.load(.metadata)
        try #require(originalMetadata.contains { $0.commonKey == .commonKeyLocation })
        if type == .mov {
            // AVAssetWriter writes these QuickTime-specific keys to MOV.
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataMake })
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataModel })
            try #require(originalMetadata.contains { $0.identifier == .quickTimeMetadataSoftware })
        }
        let result = try await MetadataScrubber.scrub(input, type: nil, into: directory)
        let output = AVURLAsset(url: try #require(result))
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
