import XCTest
import NdesCore
@testable import AppCore

@MainActor
final class PairingTests: XCTestCase {
    var env: Env!
    override func setUpWithError() throws { env = try Env(serverArgs: ["--pairing"]) }
    override func tearDown() async throws { env?.teardown() }

    func testPairingCreatesSeparateSenderKeys() async throws {
        let m = env.model
        let early = await m.createPairing(label: "iphone", serverURL: "https://inbox.example.com")
        XCTAssertFalse(early, "locked")
        await env.unlock()
        let ok = await m.createPairing(label: "iphone", serverURL: "https://inbox.example.com")
        XCTAssertTrue(ok, m.pairingMessage ?? "nil")
        let p = try XCTUnwrap(m.pairing)
        XCTAssertTrue(p.payload.hasPrefix("ndes-sender3:"), "the phone asks the server to pair: no token in the code")
        XCTAssertEqual(p.fingerprint.count, 16)
        // The payload decodes to the documented JSON.
        let body = String(p.payload.dropFirst("ndes-sender3:".count))
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let json = try XCTUnwrap(Data(base64Encoded: body + String(repeating: "=", count: (4 - body.count % 4) % 4)))
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        XCTAssertEqual(obj["v"] as? Int, 3)
        XCTAssertEqual(obj["url"] as? String, "https://inbox.example.com")
        XCTAssertEqual(obj["label"] as? String, "iphone")
        XCTAssertEqual(obj["fp"] as? String, p.fingerprint)
        XCTAssertNil(obj["token"], "no token in a pairing code")
        XCTAssertNotNil(obj["inbox_pub"]); XCTAssertNotNil(obj["k_auth"])
        let first = try PairingPayload.parse(p.payload)
        let duplicate = await m.createPairing(label: "iphone", serverURL: "https://inbox.example.com")
        XCTAssertFalse(duplicate)
        let other = await m.createPairing(label: "other-phone", serverURL: "https://inbox.example.com")
        XCTAssertTrue(other)
        let second = try PairingPayload.parse(try XCTUnwrap(m.pairing?.payload))
        XCTAssertNotEqual(first.deviceID, second.deviceID)
        XCTAssertNotEqual(first.kAuth, second.kAuth)

    }

    func testRejectedInputsNeverRunTheHelper() async {
        await env.unlock()
        let m = env.model
        for (label, url) in [("", "https://a.example"), ("has space", "https://a.example"), (String(repeating: "x", count: 33), "https://a.example"),
                             ("ok", "http://a.example"), ("ok", "https://u:p@a.example"), ("ok", "https://a.example/x"),
                             ("ok", "https://a.example?x=1"), ("ok", "not a url"), ("tel\u{e9}", "https://a.example")] {
            let r = await m.createPairing(label: label, serverURL: url)
            XCTAssertFalse(r, "\(label) \(url)")
            XCTAssertNil(m.pairing)
            XCTAssertNotNil(m.pairingMessage)
        }
    }

    func testPairingUsesThePhoneRules() async throws {
        await env.unlock()
        let m = env.model
        for url in ["https://100.101.102.103", "https://nas", "http://127.0.0.1:8485"] {
            let r = await m.createPairing(label: "iphone", serverURL: url)
            XCTAssertFalse(r, url)
            XCTAssertNil(m.pairing)
            XCTAssertTrue(m.pairingMessage?.contains("https://inbox.your-tailnet.ts.net") == true, m.pairingMessage ?? "nil")
        }
        // A tidied address goes into the code in its canonical form.
        let ok = await m.createPairing(label: "iphone", serverURL: " Inbox.Example.com/ ")
        XCTAssertTrue(ok, m.pairingMessage ?? "nil")
        XCTAssertEqual(m.pairing?.server, "https://inbox.example.com")
    }

    func testPairingClearsAfterTheLifetimeOnLockAndOnDeactivate() async throws {
        await env.unlock()
        let m = env.model
        // Within the grace period an unfinished pairing survives its QR code closing: the phone may have scanned
        // it and be waiting for approval.
        _ = await m.createPairing(label: "early", serverURL: "https://inbox.example.com")
        let early = try XCTUnwrap(m.pairing?.deviceID)
        m.clearPairing()
        await m.cleanUpPairings()
        await m.refreshDevices()
        XCTAssertEqual(m.vaultDevices.first { $0.id == early }?.revoked, false, "revoked within the grace period")

        // After it (shortened here), everything not finished is revoked.
        m.pairingGrace = 0
        m.pairingLifetime = 0.3
        _ = await m.createPairing(label: "a", serverURL: "https://inbox.example.com")
        let expired = try XCTUnwrap(m.pairing?.deviceID)
        try await Task.sleep(nanoseconds: 800_000_000)
        XCTAssertNil(m.pairing, "gone after its lifetime")
        await assertRevoked(expired)

        await assertRevoked(early)
        m.pairingLifetime = 60
        _ = await m.createPairing(label: "b", serverURL: "https://inbox.example.com")
        let locked = try XCTUnwrap(m.pairing?.deviceID)
        m.lock()
        XCTAssertNil(m.pairing, "gone on lock")

        await env.unlock()
        await assertRevoked(locked)
        _ = await m.createPairing(label: "c", serverURL: "https://inbox.example.com")
        let closed = try XCTUnwrap(m.pairing?.deviceID)
        m.clearPairing()   // the window closing, or the app losing focus
        XCTAssertNil(m.pairing)
        await assertRevoked(closed)
    }

    private func assertRevoked(_ id: String) async {
        let deadline = Date().addingTimeInterval(5)
        repeat {
            await env.model.refreshDevices()
            if env.model.vaultDevices.contains(where: { $0.id == id && $0.revoked }) { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        } while Date() < deadline
        XCTFail("Unfinished pairing was not revoked")
    }

    func testServerLabelCollisionDoesNotCreateVaultSender() async throws {
        await env.unlock()
        let created = await env.model.createPairing(label: "owner-test", serverURL: "https://inbox.example.com")
        XCTAssertFalse(created)
        XCTAssertEqual(env.model.pairingMessage, PairFailure.labelInUse.message)
        await env.model.refreshDevices()
        XCTAssertFalse(env.model.vaultDevices.contains { $0.label == "owner-test" })
    }


    func testNothingSecretOnTheCommandLine() async {
        let args = AppModel.deviceAddArguments(vault: "/v", server: "https://inbox.example.com", label: "iphone")
        XCTAssertEqual(args, ["device", "add", "--json", "--vault-key-stdin", "--vault=/v", "--server=https://inbox.example.com", "--label=iphone"])
        await env.unlock()
        _ = await env.model.createPairing(label: "iphone", serverURL: "https://inbox.example.com")
        let secret = String(env.model.pairing?.payload.dropFirst(13) ?? "")
        XCTAssertFalse(secret.isEmpty)
        XCTAssertFalse(args.joined().contains(secret))
        XCTAssertFalse(passphrase.isEmpty ? true : args.joined().contains(passphrase))
    }

    func testQRCodeRoundTrips() throws {
        let payload = "ndes-sender3:" + String(repeating: "AbC-_123", count: 80)
        let img = try XCTUnwrap(QRCode.image(for: payload))
        XCTAssertGreaterThan(img.width, 200)
        XCTAssertEqual(QRCode.decode(img), payload)
    }

    func testAccumulatorIsStrict() throws {
        let server = "https://a.example"
        let payload = try PairingPayload(url: server, inboxPub: Array(0..<32), deviceID: .random(),
                                         kAuth: Array(repeating: 7, count: 32), label: "x")
        let record = #"{"type":"payload","payload":"\#(payload.serialized())","fp":"\#(payload.fingerprint)","device_id":"\#(payload.deviceID.hex)","label":"x"}"#
        let end = #"{"type":"end"}"#
        func result(_ lines: [String]) -> DevicePairing? {
            let acc = PairingAccumulator()
            guard lines.allSatisfy({ acc.feed(Data($0.utf8)) }) else { return nil }
            return acc.result(label: "x", server: server, expires: Date())
        }
        XCTAssertNotNil(result([record, end]))
        XCTAssertNil(result([record]))
        XCTAssertNil(result([record, record, end]))
        XCTAssertNil(result([record, end, #"{"type":"surprise"}"#]))
        XCTAssertNil(result([record.replacingOccurrences(of: payload.fingerprint, with: String(repeating: "0", count: 16)), end]))
    }
}
