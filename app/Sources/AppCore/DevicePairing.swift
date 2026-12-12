import CoreImage
import Foundation
import NdesCore

/// A short-lived QR code and its check value.
public struct DevicePairing: Equatable, Sendable {
    public let payload: String
    public let fingerprint: String
    public let deviceID: String
    public let label: String
    public let server: String
    public let expires: Date
}

/// A sender registered in the vault, independently of server access.
public struct VaultDevice: Decodable, Identifiable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let revoked: Bool

    enum CodingKeys: String, CodingKey {
        case id = "device_id"
        case label, revoked
    }
}

/// Reads the records of `ndes device add --json`.
final class PairingAccumulator: @unchecked Sendable {
    private let lock = NSLock()
    private var payload: String?
    private var parsed: PairingPayload?
    private var ended = false
    private(set) var errorCode: String?

    func feed(_ d: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !ended, errorCode == nil,
              let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], let type = o["type"] as? String else { return false }
        switch type {
        case "payload":
            guard payload == nil, let p = o["payload"] as? String,
                  let decoded = try? PairingPayload.parse(p), decoded.fingerprint == o["fp"] as? String,
                  decoded.deviceID.hex == o["device_id"] as? String, decoded.label == o["label"] as? String else { return false }
            payload = p
            parsed = decoded
        case "end": ended = true
        case "error": errorCode = o["code"] as? String ?? "other"
        default: return false
        }
        return true
    }

    func result(label: String, server: String, expires: Date) -> DevicePairing? {
        lock.lock(); defer { lock.unlock() }
        guard ended, errorCode == nil, let payload, let parsed, parsed.label == label, parsed.url == server else { return nil }
        return DevicePairing(payload: payload, fingerprint: parsed.fingerprint, deviceID: parsed.deviceID.hex, label: label, server: server, expires: expires)
    }
}

/// QR codes with CoreImage (error correction M, no dependency).
public enum QRCode {
    /// A black-on-white image of the payload, `scale` pixels per module, with a quiet zone of 4 modules.
    public static func image(for text: String, scale: Int = 8) -> CGImage? {
        guard let f = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        f.setValue(Data(text.utf8), forKey: "inputMessage")
        f.setValue("M", forKey: "inputCorrectionLevel")
        guard let out = f.outputImage else { return nil }
        let quiet = 4
        let side = Int(out.extent.width) + 2 * quiet
        let ctx = CIContext(options: [.useSoftwareRenderer: true])
        let scaled = out
            .transformed(by: CGAffineTransform(translationX: CGFloat(quiet) - out.extent.minX, y: CGFloat(quiet) - out.extent.minY))
            .composited(over: CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: side, height: side)))
            .transformed(by: CGAffineTransform(scaleX: CGFloat(scale), y: CGFloat(scale)))
        // Nearest-neighbour: modules stay sharp.
        let sharp = scaled.samplingNearest()
        return ctx.createCGImage(sharp, from: CGRect(x: 0, y: 0, width: side * scale, height: side * scale))
    }

    /// Reads a QR code back (for tests).
    public static func decode(_ image: CGImage) -> String? {
        let det = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        let feats = det?.features(in: CIImage(cgImage: image)) ?? []
        return (feats.first as? CIQRCodeFeature)?.messageString
    }
}
