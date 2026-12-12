import Foundation
import NdesCore

/// A pairing code from the Mac (`ndes device add`, SPEC 6.4): an `ndes-sender3:` payload, parsed and verified by
/// NdesCore, plus the server address checked against the phone's own rules. It carries this phone's device_id and
/// its own sender key K_auth_d, but no server token: the phone asks the server for one and the owner approves.
public struct SenderPayload: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "SenderPayload(\(server.host), \(label), device \(deviceID.hex), check \(fingerprint))" }
    public var debugDescription: String { description }

    public let payload: PairingPayload
    public let server: ServerURL

    public var label: String { payload.label }
    public var deviceID: DeviceID { payload.deviceID }
    public var inboxPub: [UInt8] { payload.inboxPub }
    /// This phone's own K_auth_d. Secret.
    public var kAuth: [UInt8] { payload.kAuth }
    /// 16 lowercase hex characters over every field of the code. The owner compares it with the Mac's.
    public var fingerprint: String { payload.fingerprint }
    /// "abcd ef01 2345 6789", easier to compare by eye.
    public var spacedFingerprint: String { Self.spaced(fingerprint) }

    public enum Failure: Error, Equatable, Sendable {
        /// Not an `ndes-sender3:` code (the old `ndes-sender1:`/`ndes-sender2:` codes included).
        case notAPairingCode
        case tooLarge
        /// Bad encoding, JSON or field.
        case damaged
        case unsupportedVersion
        case fingerprintMismatch
        /// A code made without `--server`: the phone has nowhere to send to.
        case noServer
        case badURL(ServerURL.Failure)
    }

    public static func parse(_ text: String) throws -> SenderPayload {
        try parse(text, urlParser: ServerURL.parse, canonical: PairingPayload.isCanonicalURL)
    }

    /// Tests only: also accepts http://127.0.0.1:port for a loopback ndesd.
    package static func parseForTests(_ text: String) throws -> SenderPayload {
        try parse(text, urlParser: ServerURL.parseForTests, canonical: { _ in true })
    }

    private static func parse(_ text: String, urlParser: (String) throws -> ServerURL, canonical: (String) -> Bool) throws -> SenderPayload {
        var urlFailure: ServerURL.Failure?
        let p: PairingPayload
        do {
            p = try PairingPayload.parse(text) { s in
                do {
                    let u = try urlParser(s)
                    // The code is signed over the exact text, so only the canonical form is stored and compared.
                    guard canonical(s), u.canonical == s else { urlFailure = .malformed; return false }
                    return true
                } catch let f as ServerURL.Failure {
                    urlFailure = f
                    return false
                } catch {
                    urlFailure = .malformed
                    return false
                }
            }
        } catch let f as PairingPayload.Failure {
            switch f {
            case .notAPairingCode: throw Failure.notAPairingCode
            case .tooLarge: throw Failure.tooLarge
            case .unsupportedVersion: throw Failure.unsupportedVersion
            case .fingerprintMismatch: throw Failure.fingerprintMismatch
            case .badField("url"): throw Failure.badURL(urlFailure ?? .malformed)
            case .badEncoding, .badJSON, .badField: throw Failure.damaged
            }
        }
        guard !p.url.isEmpty else { throw Failure.noServer }
        let server: ServerURL
        do { server = try urlParser(p.url) } catch let f as ServerURL.Failure { throw Failure.badURL(f) }
        return SenderPayload(payload: p, server: server)
    }

    public static func spaced(_ fp: String) -> String {
        var out = ""
        for (i, c) in fp.enumerated() {
            if i > 0 && i % 4 == 0 { out.append(" ") }
            out.append(c)
        }
        return out
    }
}
