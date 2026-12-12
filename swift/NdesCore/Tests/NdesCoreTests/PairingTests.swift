import CryptoKit
import Foundation
import Testing
@testable import NdesCore

@Suite struct PairingTests {
    var phone: JSONObject { deviceVector("phone") }

    func make(url: String = "https://inbox.example.com") throws -> PairingPayload {
        try PairingPayload(url: url, inboxPub: hex(vaultVector["inbox_pub"]),
                           deviceID: DeviceID(hex: phone["device_id"] as! String), kAuth: hex(phone["k_auth"]), label: "phone")
    }

    func encode(_ json: String) -> String { PairingPayload.prefix + Base64.encodeURLUnpadded(Array(json.utf8)) }

    /// The JSON text of a payload, for tampering.
    func json(_ p: PairingPayload) -> String { String(decoding: p.json(), as: UTF8.self) }

    @Test func roundTrip() throws {
        let p = try make()
        let text = p.serialized()
        #expect(text.hasPrefix("ndes-sender3:"))
        #expect(!text.contains("=") && !text.contains("+") && !text.contains("/"))
        let q = try PairingPayload.parse(text)
        #expect(q == p)
        #expect(q.url == "https://inbox.example.com")
        #expect(q.inboxPub == hex(vaultVector["inbox_pub"]))
        #expect(q.deviceID.hex == phone["device_id"] as! String)
        #expect(q.kAuth == hex(phone["k_auth"]))
        #expect(q.label == "phone")
        #expect(q.fingerprint.count == 16)
        #expect(!q.description.contains(Base64.encode(q.kAuth)))
        #expect(try PairingPayload.parse(make(url: "").serialized()).url == "")
        #expect(try PairingPayload.parse(make(url: "https://a-b.example.se:8443").serialized()).url == "https://a-b.example.se:8443")
    }

    /// The writer's exact JSON (SPEC 6.4) and the fingerprint formula.
    @Test func matchesTheSpecFormat() throws {
        let p = try make()
        let want = #"{"v":3,"url":"https://inbox.example.com","inbox_pub":"\#(Base64.encode(hex(vaultVector["inbox_pub"])))","device_id":"\#(phone["device_id"] as! String)","k_auth":"\#(Base64.encode(hex(phone["k_auth"])))","label":"phone","fp":"\#(p.fingerprint)"}"#
        #expect(json(p) == want)
        var h = SHA256()
        let url = Array("https://inbox.example.com".utf8)
        h.update(data: [0, UInt8(url.count)] + url)
        h.update(data: hex(vaultVector["inbox_pub"]))
        h.update(data: hex(phone["device_id"]))
        h.update(data: hex(phone["k_auth"]))
        h.update(data: [0, 5] + Array("phone".utf8))
        #expect(p.fingerprint == hexEncode(Array(h.finalize()).prefix(8)))
    }

    @Test func rejects() throws {
        let p = try make()
        let j = json(p)
        func fails(_ text: String) -> PairingPayload.Failure? {
            do { _ = try PairingPayload.parse(text); return nil } catch let f as PairingPayload.Failure { return f } catch { return nil }
        }
        #expect(fails("ndes-sender2:" + Base64.encodeURLUnpadded(p.json())) == .notAPairingCode)
        #expect(fails("ndes-sender1:" + Base64.encodeURLUnpadded(p.json())) == .notAPairingCode)
        #expect(fails(" " + p.serialized()) == .notAPairingCode)
        #expect(fails(p.serialized() + String(repeating: "A", count: 2048)) == .tooLarge)
        #expect(fails(p.serialized() + "=") == .badEncoding)
        #expect(fails(PairingPayload.prefix + "+" + Base64.encodeURLUnpadded(p.json())) == .badEncoding)
        // fp mismatch: any field changed, fp kept.
        let otherLabel = j.replacingOccurrences(of: #""label":"phone""#, with: #""label":"phon3""#)
        #expect(fails(encode(otherLabel)) == .fingerprintMismatch)
        let otherURL = j.replacingOccurrences(of: "inbox.example.com", with: "evil.example.com")
        #expect(fails(encode(otherURL)) == .fingerprintMismatch)
        let flippedFP = j.replacingOccurrences(of: p.fingerprint, with: String(p.fingerprint.reversed()))
        #expect(fails(encode(flippedFP)) == .fingerprintMismatch)
        // Version, key set, order, whitespace.
        #expect(fails(encode(j.replacingOccurrences(of: #""v":3"#, with: #""v":2"#))) == .unsupportedVersion)
        #expect(fails(encode(j.replacingOccurrences(of: #"{"v":3,"#, with: #"{"v":3,"token":"x","#))) == .badJSON)
        #expect(fails(encode(j.replacingOccurrences(of: #","label":"phone""#, with: ""))) == .badJSON)
        #expect(fails(encode(j.replacingOccurrences(of: #"{"v":3,"#, with: #"{ "v":3,"#))) == .badJSON)
        #expect(fails(encode(j.replacingOccurrences(of: #""label":"phone""#, with: #""label":"ph\u006fne""#))) == .badJSON)
        #expect(fails(encode(j + " ")) == .badJSON)
        // Bad fields.
        #expect(fails(encode(j.replacingOccurrences(of: phone["device_id"] as! String, with: (phone["device_id"] as! String).uppercased()))) == .badField("device_id"))
        #expect(fails(encode(j.replacingOccurrences(of: #""fp":""#, with: #""fp":"0"#))) == .badField("fp"))
        for url in ["http://inbox.example.com", "https://10.0.0.1", "https://Inbox.example.com", "https://inbox.example.com/",
                    "https://localhost", "https://user@inbox.example.com", "https://inbox.example.com:0", "https://inbox.example.com:080",
                    "https://inbox.example.com:65536", "https://inbox.example.123", "https://-a.example.com"] {
            #expect(!PairingPayload.isCanonicalURL(url), "\(url)")
            #expect(fails(encode(j.replacingOccurrences(of: "https://inbox.example.com", with: url))) == .badField("url"), "\(url)")
            #expect(errorClass2 { _ = try make(url: url) } != nil, "\(url)")
        }
        // A caller may relax the URL check (a local test server); fp still binds it.
        let local = j.replacingOccurrences(of: "https://inbox.example.com", with: "http://127.0.0.1:8080")
        #expect(fails(encode(local)) == .badField("url"))
        #expect(throws: PairingPayload.Failure.fingerprintMismatch) { _ = try PairingPayload.parse(encode(local), checkURL: { _ in true }) }
    }

    func errorClass2(_ body: () throws -> Void) -> String? {
        do { try body(); return nil } catch { return "\(error)" }
    }
}
