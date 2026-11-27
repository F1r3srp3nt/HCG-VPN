import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Sends one HTTP request. `PinnedSession` is the production implementation;
/// tests use an in-process fake.
public protocol HTTPTransport: AnyObject {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// An HTTP error from the management API, with the contract error body when
/// the server sent one.
public struct ManagementAPIError: Error, LocalizedError, Equatable {
    public let httpStatus: Int
    public let body: APIErrorBody?

    public var code: String? { body?.code }

    public var errorDescription: String? {
        if let b = body, !b.error.isEmpty {
            return b.code.isEmpty ? b.error : "\(b.error) (\(b.code))"
        }
        return "The management server answered HTTP \(httpStatus)."
    }
}

public enum ClientError: Error, LocalizedError, Equatable {
    case badBaseURL(String)
    case unexpectedResponse(String)

    public var errorDescription: String? {
        switch self {
        case .badBaseURL(let u): return "\"\(u)\" is not an https:// management address."
        case .unexpectedResponse(let m): return "The management server sent an unexpected response: \(m)"
        }
    }
}

/// Shared request plumbing for the enrollment and management clients.
struct JSONHTTP {
    let baseURL: URL
    let transport: HTTPTransport
    var authorization: String?

    init(baseURL: URL, transport: HTTPTransport, authorization: String?) throws {
        guard baseURL.scheme?.lowercased() == "https", baseURL.host?.isEmpty == false else {
            throw ClientError.badBaseURL(baseURL.absoluteString)
        }
        self.baseURL = baseURL
        self.transport = transport
        self.authorization = authorization
    }

    /// Builds `{base}/{segments…}` with each segment percent-encoded.
    func url(_ segments: [String], query: [URLQueryItem] = []) -> URL {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/?#")
        var c = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)!
        var base = c.percentEncodedPath
        while base.hasSuffix("/") { base.removeLast() }
        let encoded = segments.map { $0.addingPercentEncoding(withAllowedCharacters: allowed) ?? $0 }
        c.percentEncodedPath = base + "/" + encoded.joined(separator: "/")
        c.queryItems = query.isEmpty ? nil : query
        return c.url!
    }

    func call<Response: Decodable>(_ method: String, _ segments: [String], query: [URLQueryItem] = [],
                                   body: Data? = nil, expect: Set<Int> = [200]) async throws -> Response {
        var req = URLRequest(url: url(segments, query: query))
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("HCGVPN-macOS/\(HCGVPNProduct.version)", forHTTPHeaderField: "User-Agent")
        if let authorization { req.setValue(authorization, forHTTPHeaderField: "Authorization") }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, resp) = try await transport.send(req)
        guard expect.contains(resp.statusCode) else {
            let errBody = try? HCGJSON.decoder().decode(APIErrorBody.self, from: data)
            throw ManagementAPIError(httpStatus: resp.statusCode, body: errBody)
        }
        do {
            return try HCGJSON.decoder().decode(Response.self, from: data)
        } catch {
            throw ClientError.unexpectedResponse(String(describing: error))
        }
    }

    static func encode<T: Encodable>(_ v: T) throws -> Data { try HCGJSON.encoder().encode(v) }
}

/// `POST {api}/v1/enroll` over a transport pinned to the invitation's `fp`.
public final class EnrollmentClient {
    private let http: JSONHTTP

    /// `accessToken` is an HCG Connect token once HCG Connect is configured;
    /// `nil` in local-administration mode.
    public init(api: URL, transport: HTTPTransport, accessToken: String? = nil) throws {
        http = try JSONHTTP(baseURL: api, transport: transport, authorization: accessToken.map { "Bearer \($0)" })
    }

    public func enroll(_ request: EnrollRequest) async throws -> EnrollResponse {
        try await http.call("POST", ["v1", "enroll"], body: JSONHTTP.encode(request), expect: [200, 201])
    }
}

/// The management administration API (docs/CONTRACTS.md), bearer token auth.
public final class ManagementClient {
    private let http: JSONHTTP
    public var baseURL: URL { http.baseURL }

    public init(baseURL: URL, transport: HTTPTransport, token: AdminToken?) throws {
        http = try JSONHTTP(baseURL: baseURL, transport: transport, authorization: token?.authorizationHeaderValue)
    }

    public func health() async throws -> ServiceHealth {
        try await http.call("GET", ["v1", "health"])
    }

    public func whoami() async throws -> WhoAmI {
        try await http.call("GET", ["v1", "admin", "whoami"])
    }

    public func workspaces() async throws -> [Workspace] {
        let r: WorkspaceList = try await http.call("GET", ["v1", "admin", "workspaces"])
        return r.workspaces
    }

    public func devices(workspace: String) async throws -> [Device] {
        let r: DeviceList = try await http.call("GET", ["v1", "admin", "workspaces", workspace, "devices"])
        return r.devices
    }

    public func createInvitation(workspace: String, subject: String, ttlMinutes: Int) async throws -> InvitationCreated {
        let body = try JSONHTTP.encode(InvitationCreateRequest(subject: subject, ttlMinutes: ttlMinutes))
        return try await http.call("POST", ["v1", "admin", "workspaces", workspace, "invitations"], body: body, expect: [200, 201])
    }

    public func revokeDevice(id: String, reason: String) async throws -> Device {
        let body = try JSONHTTP.encode(RevokeRequest(reason: reason))
        let r: RevokeResponse = try await http.call("POST", ["v1", "admin", "devices", id, "revoke"], body: body)
        return r.device
    }

    public func removeMember(workspace: String, subject: String) async throws -> [String] {
        let r: MemberRemoveResponse = try await http.call(
            "POST", ["v1", "admin", "workspaces", workspace, "members", subject, "remove"])
        return r.revokedDevices
    }

    public func gatewayHealth() async throws -> GatewayHealth {
        try await http.call("GET", ["v1", "admin", "gateway", "health"])
    }

    public func audit(limit: Int = 100) async throws -> [AuditEvent] {
        let r: AuditLog = try await http.call("GET", ["v1", "admin", "audit"], query: [URLQueryItem(name: "limit", value: String(limit))])
        return r.events
    }
}
