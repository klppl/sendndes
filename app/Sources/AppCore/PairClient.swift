import CryptoKit
import Foundation
import Security

/// Talks to the server's device pairing endpoints (`ndesd`, see SPEC 8): a device asks, the owner approves on the
/// server's page or in this app, the device collects its token once.
public enum PairFailure: Error, Equatable {
    case closed        // the pairing window is not open
    case busy          // too many requests are waiting
    case rejected      // the server refused the request as invalid
    case unreachable
    case unexpected
    case redirected    // an http:// address that the server or a proxy sends to https://
    case denied, expired, labelInUse, privatePairingRequired
    case notOffered    // a server without pairing (turned off, or an older version)
    case adminPage     // the address of the server's admin page, not the one for devices
    case ownerViaProxy, tokenRejected, notTailscaleRoute, randomUnavailable
    case httpsToAddress // https:// to a numeric address that did not answer: ndesd there speaks plain http

    public var message: String {
        switch self {
        case .closed: return "The server isn't accepting new devices right now. Open the server's web page and press Add a device, then try again."
        case .busy: return "Too many connection requests are waiting on the server. Try again in a few minutes."
        case .rejected: return "The server did not accept the request."
        case .unreachable: return "Can't reach the server. Check the address and that it is running."
        case .httpsToAddress: return "Nothing answered over https at that address. On its own port the server speaks plain http: for a Tailscale address type http://100.x.y.z:8485 (or just 100.x.y.z). Otherwise use the server's https name, for example https://inbox.your-tailnet.ts.net."
        case .unexpected: return "The server's answer was not understood."
        case .redirected: return "The server redirected the request. Use its https:// address."
        case .denied: return "The request was denied on the server."
        case .labelInUse: return "That label is already in use. Revoke the old device or choose another label."
        case .privatePairingRequired: return "Pair this Mac using the server’s private or Tailscale address."
        case .expired: return "The request ran out of time (5 minutes). Press Connect to try again."
        case .notOffered: return "This server does not accept new devices: device pairing is turned off, or the server needs an update to the latest send n*des server."
        case .adminPage: return "That looks like the server's admin page. Use the address the server shows for devices (port 8485, or your https address)."
        case .notTailscaleRoute: return RouteGuard.routeMessage
        case .randomUnavailable: return "Could not generate a pairing secret."
        case .ownerViaProxy: return "Pulling and device management need a private or Tailscale address, or NDESD_OWNER_VIA_PROXY=1 on the server."
        case .tokenRejected: return "The server rejected this device's token. Connect again."
        }
    }
}

public struct PairRequestInfo: Equatable, Sendable {
    public let id: String
    /// Six digits, shown here and on the server's page: the owner compares them.
    public let code: String
    let secret: String

    /// "123 456"
    public var spacedCode: String { code.count == 6 ? String(code.prefix(3)) + " " + String(code.suffix(3)) : code }
}

public enum PairPoll: Equatable, Sendable {
    case pending
    case approved(token: String, role: String, label: String)
    case done
}

public struct PendingPair: Equatable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let role: String
    public let code: String
    public var spacedCode: String { code.count == 6 ? String(code.prefix(3)) + " " + String(code.suffix(3)) : code }
    public var isPhone: Bool { role == "upload" }
}

public struct DeviceEntry: Equatable, Identifiable, Sendable {
    public var id: String { label }
    public let label: String
    public let role: String
    /// May read the server's copy of the vault (the owner's Mac always may).
    public var read: Bool = false
    /// A phone or another device, not the owner's Mac or a pull-only token: one that read access can be given to.
    public var canBeReader: Bool { role == "upload" || role == "upload+read" || role == "read" }
}

public struct PairingState: Equatable, Sendable {
    public var open: Bool
    public var secondsLeft: Int
    public var requests: [PendingPair]
}

enum PairClient {
    private static func secretAndHash() -> (String, String)? {
        var b = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else { return nil }
        defer { b.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        let secret = Data(b).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        return (secret, SHA256.hash(data: Data(secret.utf8)).map { String(format: "%02x", $0) }.joined())
    }

    private static func call(_ server: ServerURL, _ method: String, _ path: String, token: String? = nil, secret: String? = nil, json: [String: Any]? = nil, route: RouteGuard) async -> Result<(Int, Data), PairFailure> {
        guard route.allows(server) else { return .failure(.notTailscaleRoute) }
        guard let url = URL(string: server.canonical + path) else { return .failure(.unexpected) }
        var r = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        r.httpMethod = method
        if let token { r.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
        if let secret { r.setValue(secret, forHTTPHeaderField: "X-Pair-Secret") }
        if let json, let d = try? JSONSerialization.data(withJSONObject: json) {
            r.httpBody = d
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        switch await Transfer.run(request: r, body: nil) {
        case .failure(let f):
            if f == .redirected { return .failure(.redirected) }
            if f == .unexpectedResponse { return .failure(.unexpected) }
            return .failure(server.canonical.hasPrefix("https://") && URLPolicy.isNumericHost(server.host) ? .httpsToAddress : .unreachable)
        case .success(let (s, d)): return .success((s, d))
        }
    }

    static func request(server: ServerURL, label: String, role: String, route: RouteGuard = RouteGuard()) async -> Result<PairRequestInfo, PairFailure> {
        guard role != "both" || server.isPrivate else { return .failure(.privatePairingRequired) }
        guard let (secret, hash) = secretAndHash() else { return .failure(.randomUnavailable) }
        switch await call(server, "POST", "/v1/pair/request", json: ["label": label, "role": role, "secret_hash": hash], route: route) {
        case .failure(let f): return .failure(f)
        case .success(let (status, data)):
            switch status {
            case 201:
                guard let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], let id = o["id"] as? String, isValidID(id),
                      let code = o["code"] as? String, code.count == 6, code.allSatisfy(\.isNumber) else { return .failure(.unexpected) }
                return .success(PairRequestInfo(id: id, code: code, secret: secret))
            default: return .failure(requestFailure(status: status, body: data))
            }
        }
    }

    /// Why a pairing request was turned away. The device port answers a closed window with a JSON 403; the admin
    /// page answers a POST outside /api/ with 405, and a caller it does not serve with a plain-text 403.
    static func requestFailure(status: Int, body: Data) -> PairFailure {
        switch status {
        case 403:
            let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
            return json?["error"] is String ? .closed : .adminPage
        case 405: return .adminPage
        case 429: return .busy
        case 400: return .rejected
        case 401, 404: return .notOffered
        default: return .unexpected
        }
    }

    static func status(server: ServerURL, request: PairRequestInfo, route: RouteGuard = RouteGuard()) async -> Result<PairPoll, PairFailure> {
        guard isValidID(request.id) else { return .failure(.unexpected) }
        switch await call(server, "GET", "/v1/pair/status/" + request.id, secret: request.secret, route: route) {
        case .failure(let f): return .failure(f)
        case .success(let (status, data)):
            if status == 409 { return .failure(.labelInUse) }
            guard status == 200, let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], let state = o["state"] as? String else {
                return .failure(status == 404 ? .expired : status == 429 ? .busy : .unexpected)
            }
            switch state {
            case "pending": return .success(.pending)
            case "done": return .success(.done)
            case "denied": return .failure(.denied)
            case "expired": return .failure(.expired)
            case "approved":
                guard let t = o["token"] as? String, (32...512).contains(t.utf8.count), let role = o["role"] as? String, let label = o["label"] as? String else { return .failure(.unexpected) }
                return .success(.approved(token: t, role: role, label: label))
            default: return .failure(.unexpected)
            }
        }
    }

    private static func ownerAuthFailure(_ status: Int, server: ServerURL) -> PairFailure {
        status == 403 && !server.isPrivate ? .ownerViaProxy : .tokenRejected
    }

    // MARK: Owner calls (a token with full access)

    static func pairingState(server: ServerURL, token: String, route: RouteGuard = RouteGuard()) async -> Result<PairingState, PairFailure> {
        switch await call(server, "GET", "/v1/pair/pending", token: token, route: route) {
        case .failure(let f): return .failure(f)
        case .success(let (status, data)):
            if status == 401 || status == 403 { return .failure(ownerAuthFailure(status, server: server)) }
            guard status == 200, let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return .failure(status == 404 ? .notOffered : .unexpected) }
            let reqs: [PendingPair] = ((o["requests"] as? [[String: Any]]) ?? []).compactMap {
                guard let id = $0["id"] as? String, isValidID(id), let l = $0["label"] as? String, let r = $0["role"] as? String, let c = $0["code"] as? String else { return nil }
                return PendingPair(id: id, label: l, role: r, code: c)
            }
            return .success(PairingState(open: o["open"] as? Bool ?? false, secondsLeft: o["seconds_left"] as? Int ?? 0, requests: reqs))
        }
    }

    static func ownerAction(server: ServerURL, token: String, method: String, path: String, json: [String: Any]? = nil, route: RouteGuard = RouteGuard()) async -> Result<Void, PairFailure> {
        switch await call(server, method, path, token: token, json: json, route: route) {
        case .failure(let f): return .failure(f)
        case .success(let (status, _)):
            if (200...299).contains(status) { return .success(()) }
            if status == 409, path.hasSuffix("/approve") { return .failure(.labelInUse) }
            return .failure(status == 401 || status == 403 ? ownerAuthFailure(status, server: server) : status == 404 ? .expired : .unexpected)
        }
    }

    static func devices(server: ServerURL, token: String, route: RouteGuard = RouteGuard()) async -> Result<[DeviceEntry], PairFailure> {
        switch await call(server, "GET", "/v1/devices", token: token, route: route) {
        case .failure(let f): return .failure(f)
        case .success(let (status, data)):
            guard status == 200, let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], let list = o["devices"] as? [[String: Any]] else {
                return .failure(status == 401 || status == 403 ? ownerAuthFailure(status, server: server) : .unexpected)
            }
            return .success(list.compactMap { d in
                guard let l = d["label"] as? String, let r = d["role"] as? String else { return nil }
                return DeviceEntry(label: l, role: r, read: d["read"] as? Bool ?? false)
            })
        }
    }
}
