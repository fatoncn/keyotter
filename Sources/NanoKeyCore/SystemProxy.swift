import CFNetwork
import Darwin
import Foundation

/// The proxy from System Settings, for tools that only know the usual variables. `URLSession` uses it by itself, but
/// `gh` and `git` do not, and an app started from the Finder has none of these variables to pass on.
enum SystemProxy {
    static func environment() -> [String: String] {
        environment(CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] ?? [:])
    }

    /// Empty without a proxy that is switched on and usable. User names and passwords are not part of these settings,
    /// and a host that looks as if it held one is refused.
    static func environment(_ settings: [String: Any]) -> [String: String] {
        var result: [String: String] = [:]
        // The proxy for HTTPS is spoken to in plain HTTP as well. "socks5h" leaves looking up names to the proxy, as macOS does.
        for (kind, scheme, variable) in [("HTTP", "http", "HTTP_PROXY"), ("HTTPS", "http", "HTTPS_PROXY"), ("SOCKS", "socks5h", "ALL_PROXY")] {
            guard (settings[kind + "Enable"] as? Int) == 1, let host = (settings[kind + "Proxy"] as? String).flatMap(checked),
                  let port = settings[kind + "Port"] as? Int, (1...65535).contains(port)
            else { continue }
            for name in [variable, variable.lowercased()] { result[name] = "\(scheme)://\(host):\(port)" }
        }
        guard !result.isEmpty else { return [:] }
        var direct = ["127.0.0.1", "localhost"]
        for exception in settings["ExceptionsList"] as? [String] ?? [] {
            // Written ".local" in these variables. Other patterns, such as "<local>", have no counterpart.
            let name = exception.hasPrefix("*.") ? String(exception.dropFirst()) : exception
            if !direct.contains(name), isException(name) { direct.append(name) }
        }
        for name in ["NO_PROXY", "no_proxy"] { result[name] = direct.joined(separator: ",") }
        return result
    }

    private static func isHostName(_ text: String) -> Bool {
        (1...253).contains(text.utf8.count) && !text.hasPrefix("-") && !text.hasPrefix(".")
            && text.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_") }
    }

    private static func isIPv6(_ text: String) -> Bool {
        var address = in6_addr()
        return inet_pton(AF_INET6, text, &address) == 1
    }

    private static func checked(_ host: String) -> String? { isHostName(host) ? host : isIPv6(host) ? "[\(host)]" : nil }

    /// A name, a domain with a leading dot, an address or a range of addresses such as `10.0.0.0/8`.
    private static func isException(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 2 { return (isHostName(parts[0]) || isIPv6(parts[0])) && Int(parts[1]).map((0...128).contains) == true }
        return parts.count == 1 && (isHostName(text.hasPrefix(".") ? String(text.dropFirst()) : text) || isIPv6(text))
    }
}
