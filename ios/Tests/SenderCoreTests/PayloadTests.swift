import Foundation
import NdesCore
import Testing
@testable import SenderCore

@Suite struct PayloadTests {
    @Test func validPayload() throws {
        let f = Fixture()
        let p = try SenderPayload.parse(f.payload())
        #expect(p.server.canonical == "https://inbox.example.com")
        #expect(p.label == "iphone-1")
        #expect(p.fingerprint == f.fingerprint && p.fingerprint.count == 16)
        #expect(p.spacedFingerprint.split(separator: " ").count == 4 && p.spacedFingerprint.replacingOccurrences(of: " ", with: "") == p.fingerprint)
        #expect(p.deviceID == f.deviceID && p.inboxPub == f.pub && p.kAuth == f.auth)
        // The same as NdesCore's own payload of these fields.
        let core = try PairingPayload(url: f.url, inboxPub: f.pub, deviceID: f.deviceID, kAuth: f.auth, label: f.label)
        #expect(core.serialized() == f.payload() && core.fingerprint == f.fingerprint)
        // Printing it never shows the sender key.
        let text = "\(p) \(String(reflecting: p))"
        #expect(text.contains("iphone-1") && text.contains(f.deviceHex) && !text.contains(Data(f.auth).base64EncodedString()))
    }

    /// Only `ndes-sender3:` is a pairing code. The old codes (with a token from the Mac, or without a device key)
    /// are refused, whatever they hold.
    @Test func wrongPrefixIsNotAPairingCode() throws {
        let f = Fixture()
        for prefix in ["ndes-sender1:", "ndes-sender2:", "ndes-sender:", "NDES-SENDER3:", "ndes-sender4:", " ndes-sender3:", ""] {
            var g = f; g.prefix = prefix
            #expect(throws: SenderPayload.Failure.notAPairingCode, "\(prefix)") { _ = try SenderPayload.parse(g.payload()) }
        }
        // An old version 2 code, as the previous app accepted it.
        let v2 = #"{"v":2,"url":"https://inbox.example.com","inbox_pub":"\#(Data(f.pub).base64EncodedString())","k_auth":"\#(Data(f.auth).base64EncodedString())","label":"iphone-1","fp":"00000000"}"#
        #expect(throws: SenderPayload.Failure.notAPairingCode) { _ = try SenderPayload.parse("ndes-sender2:" + b64url(Data(v2.utf8))) }
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse("ndes-sender3:" + b64url(Data(v2.utf8))) }
        var g = f; g.version = 2
        #expect(throws: SenderPayload.Failure.unsupportedVersion) { _ = try SenderPayload.parse(g.payload()) }
    }

    @Test func fingerprintMismatchIsRefused() {
        var f = Fixture(); f.fp = String(repeating: "0", count: 16)
        #expect(throws: SenderPayload.Failure.fingerprintMismatch) { _ = try SenderPayload.parse(f.payload()) }
        // A changed field under the original fingerprint: every field is covered.
        let fp = Fixture().fingerprint
        var g = Fixture(); g.fp = fp; g.device[0] ^= 1
        #expect(throws: SenderPayload.Failure.fingerprintMismatch) { _ = try SenderPayload.parse(g.payload()) }
        g = Fixture(); g.fp = fp; g.auth[31] ^= 1
        #expect(throws: SenderPayload.Failure.fingerprintMismatch) { _ = try SenderPayload.parse(g.payload()) }
        g = Fixture(); g.fp = fp; g.url = "https://evil.example.com"
        #expect(throws: SenderPayload.Failure.fingerprintMismatch) { _ = try SenderPayload.parse(g.payload()) }
        g = Fixture(); g.fp = fp; g.label = "iphone-2"
        #expect(throws: SenderPayload.Failure.fingerprintMismatch) { _ = try SenderPayload.parse(g.payload()) }
        g = Fixture(); g.fp = "ABCDEF0123456789"
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(g.payload()) }
        g = Fixture(); g.fp = String(fp.prefix(8))   // the old 32-bit check value
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(g.payload()) }
    }

    @Test func serverAddressRules() {
        func fails(_ url: String, _ expect: SenderPayload.Failure, _ line: Int = #line) {
            var f = Fixture(); f.url = url
            do { _ = try SenderPayload.parse(f.payload()); Issue.record("accepted \(url) at line \(line)") }
            catch let e as SenderPayload.Failure { #expect(e == expect, "\(url): \(e)") }
            catch { Issue.record("wrong error \(error)") }
        }
        fails("http://inbox.example.com", .badURL(.notHTTPS))
        fails("http://127.0.0.1:8485", .badURL(.notHTTPS))
        fails("https://u:p@inbox.example.com", .badURL(.hasUserInfo))
        fails("https://192.168.1.5", .badURL(.ipLiteral))
        fails("https://inbox.example.com/api", .badURL(.hasPathQueryOrFragment))
        // Not the canonical form the Mac writes, though the phone would read the address the same way.
        fails("https://Inbox.Example.com", .badURL(.malformed))
        fails("https://inbox.example.com/", .badURL(.malformed))
        // A code made without --server gives the phone nowhere to send to.
        fails("", .noServer)
        // Loopback http only through the test-only door.
        var f = Fixture(); f.url = "http://127.0.0.1:8485"
        #expect(throws: SenderPayload.Failure.badURL(.notHTTPS)) { _ = try SenderPayload.parse(f.payload()) }
        #expect((try? SenderPayload.parseForTests(f.payload()))?.server.canonical == "http://127.0.0.1:8485")
    }

    @Test func rejectsDamagedCodes() {
        let good = Fixture().payload()
        for bad in [" " + good, good + "\n", good + "=", "ndes-sender3:", "ndes-sender3:!!!!", "ndes-sender3:abcde", String(good.dropLast())] {
            #expect(throws: SenderPayload.Failure.self, "\(bad.prefix(30))") { _ = try SenderPayload.parse(bad) }
        }
        let big = PairingPayload.prefix + String(repeating: "A", count: PairingPayload.maxCharacters)
        #expect(throws: SenderPayload.Failure.tooLarge) { _ = try SenderPayload.parse(big) }
        var f = Fixture(); f.extra = #","token":"\#(testToken)""#
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(f.payload()) }
        f = Fixture(); f.label = "has space"
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(f.payload()) }
        f = Fixture(); f.auth = [UInt8](repeating: 0, count: 32)
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(f.payload()) }
        f = Fixture(); f.device = [UInt8](repeating: 1, count: 15)
        #expect(throws: SenderPayload.Failure.damaged) { _ = try SenderPayload.parse(f.payload()) }
    }

    /// Mutations of a valid code never crash, and anything accepted is a complete, verified code.
    @Test func fuzz() {
        let good = Array(Fixture().payload().utf8)
        var rng = SystemRandomNumberGenerator()
        var accepted = 0
        for _ in 0..<20_000 {
            var m = good
            switch Int.random(in: 0..<5, using: &rng) {
            case 0: m[Int.random(in: 0..<m.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
            case 1: m.removeSubrange(Int.random(in: 0..<m.count, using: &rng)..<m.count)
            case 2: m.insert(UInt8.random(in: 0...255, using: &rng), at: Int.random(in: 0...m.count, using: &rng))
            case 3: m = m + Array(repeating: 65, count: Int.random(in: 0...3000, using: &rng))
            default: m = (0..<Int.random(in: 0...200, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
            }
            if let s = String(bytes: m, encoding: .utf8), let p = try? SenderPayload.parse(s) {
                accepted += 1
                #expect(p.server.canonical.hasPrefix("https://") && p.fingerprint.count == 16)
            }
        }
        #expect(accepted < 20_000)
    }

    @Test func serverURLPolicy() throws {
        for ok in ["https://inbox.example.com", "https://Inbox.Example.com/", "https://a.b:8443", "https://xn--hej-5qa.example.se"] {
            let u = try ServerURL.parse(ok)
            #expect(u.canonical.hasPrefix("https://"), "\(ok)")
        }
        #expect(try ServerURL.parse("https://Inbox.Example.com/").canonical == "https://inbox.example.com")
        let bad: [(String, ServerURL.Failure?)] = [
            ("http://inbox.example.com", .notHTTPS), ("inbox.example.com", .notHTTPS), ("ftp://x.example.com", .notHTTPS),
            ("https://user@inbox.example.com", .hasUserInfo), ("https://u:p@inbox.example.com", .hasUserInfo),
            ("https://inbox.example.com/api", .hasPathQueryOrFragment), ("https://inbox.example.com?x=1", .hasPathQueryOrFragment),
            ("https://inbox.example.com/#x", .hasPathQueryOrFragment), ("https://inbox.example.com//", .hasPathQueryOrFragment),
            ("https://127.0.0.1", .ipLiteral), ("https://10.0.0.5:8443", .ipLiteral), ("https://[::1]", .ipLiteral),
            ("https://[2001:db8::1]:443", .ipLiteral), ("https://2130706433", nil), ("https://127.0.0.0x1", .ipLiteral), ("https://1.0x1", .ipLiteral), ("https://example.0xff", .ipLiteral), ("https://1.2.3.4.", nil),
            ("https://inbox.example.com.", nil), ("https://.example.com", nil), ("https://example..com", nil), ("https://localhost", nil),
            ("https://inbox", nil), ("https://", nil), ("https://-bad.example.com", nil), ("https://bad-.example.com", nil),
            ("https://ex ample.com", nil), ("https://inbox.example.com:0", nil), ("https://inbox.example.com:65536", nil),
            ("https://inbox.example.com:80a", nil), ("https://inbox.example.com:", nil), ("https://inbox.exämple.com", nil),
            ("https://inbox.example.com\\@evil.com", nil), ("https://inbox.example.com\n", nil), ("https://" + String(repeating: "a", count: 64) + ".com", nil),
            ("https://ex_ample.com", nil), ("HTTP://inbox.example.com", .notHTTPS),
        ]
        for (s, expect) in bad {
            do { _ = try ServerURL.parse(s); Issue.record("accepted \(s)") }
            catch let e as ServerURL.Failure { if let expect { #expect(e == expect, "\(s)") } }
            catch { Issue.record("wrong error for \(s)") }
        }
        // Loopback http only through the test-only door.
        #expect(throws: ServerURL.Failure.self) { _ = try ServerURL.parse("http://127.0.0.1:8485") }
        #expect(try ServerURL.parseForTests("http://127.0.0.1:8485").canonical == "http://127.0.0.1:8485")
        #expect(throws: ServerURL.Failure.self) { _ = try ServerURL.parseForTests("http://10.0.0.1:8485") }
    }
}
