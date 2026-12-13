import Foundation

/// D-A7: https, or plain http only to loopback or a Tailscale address
/// (100.64.0.0/10), written as an IP literal. Produces the one canonical string
/// used both for URLSession and for `ndes pull --server=`.
public struct ServerURL: Equatable {
    public let canonical: String
    public let host: String

    var isPrivate: Bool {
        if host.hasSuffix(".ts.net") || host.hasSuffix(".local") || host == "localhost" || URLPolicy.isTrustedLiteral(host) { return true }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 {
            let address = UInt32(bigEndian: ipv4.s_addr)
            return address >> 24 == 10 || address >> 20 == 0xac1 || address >> 16 == 0xc0a8
        }
        var ipv6 = in6_addr()
        return inet_pton(AF_INET6, host, &ipv6) == 1 && withUnsafeBytes(of: ipv6) { $0[0] & 0xfe == 0xfc }
    }
}

public enum URLPolicyError: Error, Equatable {
    case invalid
    case plainHTTPNotAllowed

    public var message: String {
        switch self {
        case .invalid:
            return "That is not a server address this app can use. " + URLPolicy.example + "."
        case .plainHTTPNotAllowed:
            return "Plain http only works for a server on this Mac or a Tailscale address. " + URLPolicy.example + "."
        }
    }
}

public enum PhoneAddressProblem: Error, Equatable {
    case invalid, notHTTPS, ipLiteral, singleLabel

    public var message: String {
        switch self {
        case .invalid: return "The phone can't use that address. " + URLPolicy.example + "."
        case .notHTTPS: return "The phone only connects over https. " + URLPolicy.example + "."
        case .ipLiteral: return "The phone needs the server's name, not a numeric address. " + URLPolicy.example + "."
        case .singleLabel: return "The phone needs the server's full name, with a dot in it. " + URLPolicy.example + "."
        }
    }
}

public enum URLPolicy {
    static let example = "Use the https address of your server, for example https://inbox.your-tailnet.ts.net"

    /// ndesd's default port, assumed for a bare Tailscale or loopback address typed without one.
    public static let defaultServerPort = 8485

    /// Tidies what a person typed or pasted before `parse`, which stays strict (its cases are shared with the Go
    /// helper): surrounding whitespace and trailing slashes go, a missing scheme means https:// (but http:// for a
    /// Tailscale or loopback IP address, which ndesd serves as plain http, with port 8485 when none is given), and
    /// http://localhost means http://127.0.0.1. The server's admin page lives on the same address under
    /// /admin, so a pasted admin page address (…/admin, …/admin/?code=…) means the server itself.
    public static func normalize(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return s }
        if s.range(of: "://") == nil {
            let l = s.lowercased()
            if l == "localhost" || l.hasPrefix("localhost:") {
                s = "http://" + s
            } else if let (host, hasPort) = bareAddress(s), isTrustedLiteral(host) {
                s = "http://" + s + (hasPort ? "" : ":\(defaultServerPort)")
            } else {
                s = "https://" + s
            }
        }
        if let scheme = s.range(of: "://"), let slash = s[scheme.upperBound...].firstIndex(of: "/") {
            let path = s[slash...].lowercased()
            if path == "/admin" || ["/admin/", "/admin?", "/admin#"].contains(where: path.hasPrefix) {
                s = String(s[..<slash])
            }
        }
        while s.hasSuffix("/") { s.removeLast() }
        let l = s.lowercased()
        if l == "http://localhost" || l.hasPrefix("http://localhost:") { s = "http://127.0.0.1" + s.dropFirst("http://localhost".count) }
        return s
    }

    /// The host of "host", "host:port", "[v6]" or "[v6]:port" with no scheme, and whether a port was given.
    /// Anything after the authority (a path) is kept out of the host.
    static func bareAddress(_ s: String) -> (String, Bool)? {
        let authority = s.prefix { $0 != "/" }
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return nil }
            let host = String(authority[authority.index(after: authority.startIndex)..<close])
            return (host, authority[authority.index(after: close)...].hasPrefix(":"))
        }
        let parts = authority.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count <= 2, let host = parts.first else { return nil }
        return (String(host), parts.count == 2)
    }

    /// `normalize`, then `parse`: for addresses typed in the app.
    public static func parseTyped(_ raw: String) throws -> ServerURL {
        try parse(normalize(raw))
    }

    /// The rules the iPhone app applies to the address in a pairing code (ios/Sources/SenderCore/ServerURL.swift):
    /// https only, and a real DNS name (no IP address, no single-label name such as "nas"). Returns the canonical
    /// address, or a message a person can act on.
    public static func phoneAddress(_ raw: String) -> Result<String, PhoneAddressProblem> {
        let typed = normalize(raw)
        if typed.range(of: "://[") != nil { return .failure(.ipLiteral) }
        let u: ServerURL
        do { u = try parse(typed) } catch { return .failure(error as? URLPolicyError == .plainHTTPNotAllowed ? .notHTTPS : .invalid) }
        guard u.canonical.hasPrefix("https://") else { return .failure(.notHTTPS) }
        let host = u.host
        if host.contains(":") { return .failure(.ipLiteral) }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        func numeric(_ l: Substring) -> Bool {
            l.allSatisfy(\.isNumber) || (l.hasPrefix("0x") && l.dropFirst(2).allSatisfy(\.isHexDigit))
        }
        if let last = labels.last, numeric(last) { return .failure(.ipLiteral) }
        guard labels.count >= 2 else { return .failure(.singleLabel) }
        for l in labels {
            guard (1...63).contains(l.utf8.count), l.first != "-", l.last != "-" else { return .failure(.invalid) }
        }
        return .success(u.canonical)
    }

    public static func parse(_ raw: String) throws -> ServerURL {
        // Printable ASCII only, no percent-escapes or backslashes: nothing for the
        // two URL parsers (Foundation here, Go in the helper) to read differently.
        guard !raw.isEmpty, raw.utf8.count <= 300,
              raw.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f && $0 != 0x25 && $0 != 0x5c })
        else { throw URLPolicyError.invalid }
        // URLComponents reads "host:" as "host"; Go rejects an empty port, so reject it here too (L12).
        if let r = raw.range(of: "://"), raw[r.upperBound...].prefix(while: { $0 != "/" }).hasSuffix(":") { throw URLPolicyError.invalid }
        guard let c = URLComponents(string: raw),
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.path.isEmpty || c.path == "/",
              let scheme = c.scheme?.lowercased(), let rawHost = c.host, !rawHost.isEmpty
        else { throw URLPolicyError.invalid }
        if let p = c.port, !(1...65535).contains(p) { throw URLPolicyError.invalid }
        var host = rawHost.lowercased()
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        var hostText = host
        switch scheme {
        case "https":
            let labels = host.split(separator: ".", omittingEmptySubsequences: false)
            guard host.utf8.count <= 253,
                  host.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2d || $0 == 0x2e }),
                  !labels.contains(where: { $0.isEmpty })
            else { throw URLPolicyError.invalid }
        case "http":
            guard isTrustedLiteral(host) else {
                // A name or any other address: say so, but not for garbage.
                throw URLPolicyError.plainHTTPNotAllowed
            }
            if host.contains(":") { hostText = "[\(host)]" }
        default:
            throw URLPolicyError.invalid
        }
        let port = c.port.map { ":\($0)" } ?? ""
        return ServerURL(canonical: "\(scheme)://\(hostText)\(port)", host: host)
    }

    /// An IPv4 or IPv6 address rather than a name.
    static func isNumericHost(_ host: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1
    }

    static func isTrustedLiteral(_ host: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            // inet_pton reads "100.064.0.1" as decimal; Go's netip rejects leading zeros (L12). Require the
            // canonical dotted-decimal spelling so both sides give the same answer.
            var back = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &v4, &back, socklen_t(INET_ADDRSTRLEN)) != nil, String(cString: back) == host else { return false }
            let a = UInt32(bigEndian: v4.s_addr)
            let loopback = (a >> 24) == 127
            let tailscale = (a & 0xFFC0_0000) == 0x6440_0000 // 100.64.0.0/10
            return loopback || tailscale
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            return bytes == [UInt8](repeating: 0, count: 15) + [1]
        }
        return false
    }
}
