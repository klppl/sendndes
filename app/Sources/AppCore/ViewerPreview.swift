import Foundation
import ImageIO
import PDFKit

/// Prepared on one worker and then transferred to the main actor for display.
public enum ViewerPreview: @unchecked Sendable {
    case image(CGImage), pdf(PDFDocument), text(String), unsupported

    public static func decode(_ data: Data, kind: ViewerKind) -> ViewerPreview {
        guard !Task.isCancelled else { return .unsupported }
        switch kind {
        case .image:
            guard let source = CGImageSourceCreateWithData(data as CFData, nil),
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int,
                  let height = properties[kCGImagePropertyPixelHeight] as? Int,
                  width > 0, height > 0, width <= 12_000_000 / height,
                  let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                    kCGImageSourceCreateThumbnailFromImageAlways: true,
                    kCGImageSourceCreateThumbnailWithTransform: true,
                    kCGImageSourceThumbnailMaxPixelSize: 4096,
                    kCGImageSourceShouldCacheImmediately: true
                  ] as CFDictionary) else { return .unsupported }
            return .image(image)
        case .pdf:
            guard let doc = PDFDocument(data: data), (1...128).contains(doc.pageCount),
                  !Task.isCancelled else { return .unsupported }
            PDFSanitizer.stripOutsideActions(doc)
            return .pdf(doc)
        case .text: return .text(String(decoding: data, as: UTF8.self))
        default: return .unsupported
        }
    }
}
