import Foundation

/// Reads the status file the helper writes (`hcg.vpn.status/1`). Read-only.
public struct StatusFileReader {
    public let path: String

    public init(path: String = HCGVPNProduct.statusFilePath) { self.path = path }

    /// `nil` when the file does not exist (the helper never ran).
    public func read() throws -> VPNStatus? {
        guard FileManager.default.fileExists(atPath: path) else { return nil }
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let s = try HCGJSON.decoder().decode(VPNStatus.self, from: data)
        guard s.format == ContractFormat.status else {
            throw ClientError.unexpectedResponse("status file format \"\(s.format)\"")
        }
        return s
    }
}

/// What goes through the tunnel and what does not, in plain words. Built from
/// the profile (before connecting) or the live status.
public struct RoutingSummary: Hashable, Sendable {
    public let tunnelRoutes: [String]
    public let dnsServers: [String]
    public let matchDomains: [String]
    public let mailRoutes: [String]

    public init(profile: Profile) {
        tunnelRoutes = profile.routes.allowedIPs
        dnsServers = profile.dns.servers
        matchDomains = profile.dns.matchDomains
        mailRoutes = profile.mailRoute?.allowedIPs ?? []
    }

    public init(status: VPNStatus) {
        tunnelRoutes = status.routes
        dnsServers = status.dns?.servers ?? []
        matchDomains = status.dns?.matchDomains ?? []
        mailRoutes = status.mailRoute?.allowedIPs ?? []
    }

    public var routesStatement: String {
        tunnelRoutes.isEmpty
            ? "No destinations are routed through the tunnel."
            : "Only these destinations go through the tunnel: \(tunnelRoutes.joined(separator: ", "))."
    }

    public var dnsStatement: String {
        if matchDomains.isEmpty || dnsServers.isEmpty {
            return "No names are resolved through the VPN; all lookups use your normal DNS resolver."
        }
        return "Only names under \(matchDomains.joined(separator: ", ")) are sent to \(dnsServers.joined(separator: ", ")). All other lookups use your normal DNS resolver."
    }

    public static let everythingElseStatement =
        "All other traffic does NOT use the VPN: it leaves this Mac exactly as it would without HCG VPN. This is a split tunnel; full-tunnel routing is never offered."
}

/// Masks secrets in text that people copy out of the app (diagnostics).
public enum Redactor {
    private static let patterns: [(NSRegularExpression, String)] = {
        let specs: [(String, String)] = [
            // Invitations
            (#"hcgvpn1:[A-Za-z0-9_\-]+"#, "hcgvpn1:<redacted>"),
            // Invitation codes such as Q7RM-4KXP-9TDA-H2WC
            (#"\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}\b"#, "<code redacted>"),
            // Bearer tokens
            (#"(?i)bearer\s+[A-Za-z0-9._~+/\-]+=*"#, "Bearer <redacted>"),
            // 32-byte keys in standard base64 (WireGuard, Ed25519): private and
            // public keys look alike, so every one is masked.
            (#"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(?![A-Za-z0-9+/=])"#, "<key redacted>"),
        ]
        return specs.map { (try! NSRegularExpression(pattern: $0.0), $0.1) }
    }()

    public static func redact(_ text: String) -> String {
        var out = text
        for (re, template) in patterns {
            let range = NSRange(out.startIndex..<out.endIndex, in: out)
            out = re.stringByReplacingMatches(in: out, options: [], range: range,
                                              withTemplate: NSRegularExpression.escapedTemplate(for: template))
        }
        return out
    }
}

extension DiagnosticsReport {
    /// A plain-text report for pasting into a support request, with keys,
    /// tokens and invitation codes masked.
    public func redactedText(status: VPNStatus? = nil) -> String {
        var lines: [String] = []
        lines.append("HCG VPN diagnostics (\(HCGVPNProduct.productID) \(HCGVPNProduct.version), macOS client)")
        lines.append("Generated: \(generatedAt.map(RFC3339.format) ?? "unknown")")
        if let s = status {
            lines.append("State: \(s.state.rawValue)\(s.detail.isEmpty ? "" : " — \(s.detail)")")
            if let ws = s.workspace { lines.append("Workspace: \(ws.displayName) (\(ws.id))") }
            if !s.interface.isEmpty { lines.append("Interface: \(s.interface)") }
            if !s.routes.isEmpty { lines.append("Tunnel routes: \(s.routes.joined(separator: ", "))") }
        }
        lines.append("")
        for c in checks {
            let title = c.title.isEmpty ? c.id : c.title
            lines.append("[\(c.result.rawValue.uppercased())] \(title) (\(c.id))\(c.detail.isEmpty ? "" : ": \(c.detail)")")
        }
        let counts = CheckResult.allCases.compactMap { r -> String? in
            let n = checks.filter { $0.result == r }.count
            return n == 0 ? nil : "\(n) \(r.rawValue)"
        }
        lines.append("")
        lines.append("Summary: \(counts.joined(separator: ", "))")
        return Redactor.redact(lines.joined(separator: "\n"))
    }
}
