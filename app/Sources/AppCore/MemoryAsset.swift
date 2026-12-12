import AVFoundation
import Foundation

/// Serves an AVURLAsset from memory: the asset's URL uses a private scheme that AVFoundation can't load by
/// itself, so every read comes through this delegate and is answered from `data` (no file, no copy).
/// The asset may not follow references to other media (QuickTime reference movies, external data references):
/// a crafted movie could otherwise make the app fetch a URL just by being opened.
public final class MemoryAssetLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    public static let scheme = "sendndes-mem"
    static let chunk = 1 << 20
    private let data: Data
    private let contentType: String
    private let queue = DispatchQueue(label: "sendndes.viewer.loader")
    private let lock = NSLock()
    private var cancelled = false
    private var assetRef: AVURLAsset?

    /// `contentType` is a UTI, e.g. "public.mpeg-4".
    public init(data: Data, contentType: String) {
        self.data = data
        self.contentType = contentType
    }

    public func asset(fileExtension ext: String) -> AVURLAsset {
        let url = URL(string: "\(Self.scheme)://file/\(UUID().uuidString)" + (ext.isEmpty ? "" : "." + ext))!
        let a = AVURLAsset(url: url, options: [AVURLAssetReferenceRestrictionsKey: AVAssetReferenceRestrictions.forbidAll.rawValue])
        a.resourceLoader.setDelegate(self, queue: queue)
        lock.lock(); assetRef = a; lock.unlock()
        return a
    }

    /// Stops answering, detaches from the asset and waits for a read in progress to end, so the bytes behind
    /// `data` can be zeroed right after this returns. Reads after this fail. Not to be called on the loader queue.
    public func cancel() {
        lock.lock(); cancelled = true; let a = assetRef; assetRef = nil; lock.unlock()
        a?.resourceLoader.setDelegate(nil, queue: nil)
        a?.cancelLoading()
        queue.sync {}
    }

    private var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }

    public func resourceLoader(_ resourceLoader: AVAssetResourceLoader,
                               shouldWaitForLoadingOfRequestedResource req: AVAssetResourceLoadingRequest) -> Bool {
        guard !isCancelled, req.request.url?.scheme == Self.scheme else { return false }
        if let info = req.contentInformationRequest {
            info.contentType = contentType
            info.contentLength = Int64(data.count)
            info.isByteRangeAccessSupported = true
        }
        if let d = req.dataRequest {
            guard let range = Self.range(offset: d.currentOffset, length: d.requestedLength, start: d.requestedOffset,
                                         toEnd: d.requestsAllDataToEndOfResource, size: data.count) else {
                req.finishLoading(with: NSError(domain: NSURLErrorDomain, code: NSURLErrorDataLengthExceedsMaximum))
                return true
            }
            var off = range.lowerBound
            while off < range.upperBound {
                if isCancelled || req.isCancelled { req.finishLoading(with: NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled)); return true }
                let n = min(Self.chunk, range.upperBound - off)
                d.respond(with: slice(off, n))
                off += n
            }
        }
        req.finishLoading()
        return true
    }

    /// The bytes still to send for a data request: from `offset` (where the request stands now) to the end
    /// of what was asked for, cut off at the end of the data (a read that runs past EOF gets what there is).
    /// Nil when the request starts at or past the end (and wants bytes), or the numbers make no sense.
    static func range(offset: Int64, length: Int, start: Int64, toEnd: Bool, size: Int) -> Range<Int>? {
        let size64 = Int64(size)
        guard start >= 0, offset >= start, offset <= size64, length >= 0 else { return nil }
        let end: Int64
        if toEnd { end = size64 } else {
            guard length == 0 || start < size64 else { return nil }
            let (e, over) = start.addingReportingOverflow(Int64(length))
            end = over ? size64 : min(e, size64)
        }
        guard offset <= end else { return nil }
        return Int(offset)..<Int(end)
    }

    /// A view into `data` without copying; the slice keeps `data` alive.
    private func slice(_ off: Int, _ n: Int) -> Data {
        let parent = data
        return parent.withUnsafeBytes { raw -> Data in
            let p = UnsafeMutableRawPointer(mutating: raw.baseAddress! + off)
            return Data(bytesNoCopy: p, count: n, deallocator: .custom { _, _ in withExtendedLifetime(parent) {} })
        }
    }
}
