import Foundation

/// H1: plain http is only acceptable inside the Tailscale tunnel. The URL policy trusts the destination
/// address, which says nothing about the path: with Tailscale off (or after sleep) packets to 100.x leave
/// through the default gateway. Before talking plain http to a 100.64.0.0/10 address, ask the OS which
/// interface it would use for that destination (a connected UDP socket, nothing is sent) and require a
/// Tailscale one (`utun*`, `tailscale*`, or a name the user listed). Fails closed. Loopback and https are
/// not checked.
public final class RouteGuard {
    /// Local interface and Tailscale source address must agree. Returns the interface name or nil.
    public var lookup: (String) -> String?
    /// Extra interface names accepted as Tailscale (UserDefaults key `tailscaleInterfaces`, comma separated).
    public var extraInterfaces: () -> [String]

    public static let defaultsKey = "tailscaleInterfaces"

    public init(lookup: @escaping (String) -> String? = RouteGuard.systemLookup,
                extraInterfaces: @escaping () -> [String] = { [] }) {
        self.lookup = lookup
        self.extraInterfaces = extraInterfaces
    }

    /// Interface names from a user-typed list; anything that is not a plain interface name is dropped.
    public static func parseInterfaceList(_ text: String) -> [String] {
        text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter {
            !$0.isEmpty && $0.utf8.count <= 15 && $0.utf8.allSatisfy {
                ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x41 && $0 <= 0x5a) || $0 == 0x2e || $0 == 0x5f || $0 == 0x2d
            }
        }
    }

    /// True when no check applies or the route goes through a Tailscale interface.
    public func allows(_ server: ServerURL) -> Bool {
        guard server.canonical.hasPrefix("http://"), Self.isTailscaleAddress(server.host) else { return true }
        guard let name = lookup(server.host) else { return false }
        return Self.isTailscaleInterface(name, extra: extraInterfaces())
    }

    static func isTailscaleInterface(_ name: String, extra: [String]) -> Bool {
        name.hasPrefix("utun") || name.hasPrefix("tailscale") || extra.contains(name)
    }

    static func isTailscaleAddress(_ host: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            return (UInt32(bigEndian: v4.s_addr) & 0xFFC0_0000) == 0x6440_0000
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, host, &v6) == 1 else { return false }
        return withUnsafeBytes(of: v6) { $0.prefix(6).elementsEqual([0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]) }
    }

    public static let routeMessage = "The route to this address does not go through Tailscale; is Tailscale connected?"

    public static func systemLookup(_ host: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
        hints.ai_socktype = SOCK_DGRAM
        var results: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "9", &hints, &results) == 0, let dst = results else { return nil }
        defer { freeaddrinfo(dst) }
        let s = socket(dst.pointee.ai_family, SOCK_DGRAM, 0)
        guard s >= 0 else { return nil }
        defer { close(s) }
        guard connect(s, dst.pointee.ai_addr, dst.pointee.ai_addrlen) == 0 else { return nil }

        func address(_ addr: UnsafePointer<sockaddr>) -> String? {
            var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &name, socklen_t(name.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            return String(cString: name)
        }

        var local = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let source = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(s, $0, &len) == 0 ? address($0) : nil
            }
        }
        guard let source, isTailscaleAddress(source) else { return nil }
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(list) }
        var candidate: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = candidate {
            if let addr = entry.pointee.ifa_addr, address(addr) == source { return String(cString: entry.pointee.ifa_name) }
            candidate = entry.pointee.ifa_next
        }
        return nil
    }
}
