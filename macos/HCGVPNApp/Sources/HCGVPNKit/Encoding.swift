import Foundation

// Encodings from the "Encodings" table in docs/CONTRACTS.md.

/// base64url **without** padding (RFC 4648 §5): signed payloads, invitations.
public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        var s = data.base64EncodedString()
        s = s.replacingOccurrences(of: "+", with: "-")
        s = s.replacingOccurrences(of: "/", with: "_")
        while s.hasSuffix("=") { s.removeLast() }
        return s
    }

    /// Decodes base64url. Trailing `=` padding is tolerated; any character
    /// outside the base64url alphabet (including standard `+` and `/`) is refused.
    public static func decode(_ string: String) -> Data? {
        var body = Substring(string)
        while body.hasSuffix("=") { body.removeLast() }
        var std = ""
        std.reserveCapacity(body.utf8.count + 3)
        for u in body.unicodeScalars {
            switch u {
            case "A"..."Z", "a"..."z", "0"..."9": std.unicodeScalars.append(u)
            case "-": std.append("+")
            case "_": std.append("/")
            default: return nil
            }
        }
        switch std.utf8.count % 4 {
        case 0: break
        case 1: return nil
        case let r: std += String(repeating: "=", count: 4 - r)
        }
        return Data(base64Encoded: std)
    }
}

/// Standard base64 **with** padding (WireGuard keys, Ed25519 public keys).
public enum StdBase64 {
    /// Decodes standard base64 and requires exactly `length` bytes when given.
    public static func decode(_ string: String, length: Int? = nil) -> Data? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let d = Data(base64Encoded: trimmed) else { return nil }
        if let length, d.count != length { return nil }
        return d
    }
}

public enum Hex {
    private static let digits = Array("0123456789abcdef".utf8)

    /// Lowercase hex.
    public static func encode<D: Sequence>(_ bytes: D) -> String where D.Element == UInt8 {
        var out = [UInt8]()
        for b in bytes {
            out.append(digits[Int(b >> 4)])
            out.append(digits[Int(b & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    public static func decode(_ string: String) -> Data? {
        let u = Array(string.utf8)
        guard u.count % 2 == 0 else { return nil }
        var out = Data(capacity: u.count / 2)
        var i = 0
        while i < u.count {
            guard let hi = nibble(u[i]), let lo = nibble(u[i + 1]) else { return nil }
            out.append(hi << 4 | lo)
            i += 2
        }
        return out
    }

    /// True for exactly 64 lowercase hex characters (a SHA-256 in contract form).
    public static func isLowercaseSHA256(_ s: String) -> Bool {
        let u = Array(s.utf8)
        return u.count == 64 && u.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    private static func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x61...0x66: return c - 0x61 + 10
        case 0x41...0x46: return c - 0x41 + 10
        default: return nil
        }
    }

    /// "ab12 cd34 …" in groups of four, for people comparing fingerprints.
    public static func grouped(_ hex: String, group: Int = 4) -> String {
        var parts: [String] = []
        var cur = ""
        for ch in hex {
            cur.append(ch)
            if cur.count == group { parts.append(cur); cur = "" }
        }
        if !cur.isEmpty { parts.append(cur) }
        return parts.joined(separator: " ")
    }
}

/// Comparison that does not stop at the first differing byte.
public enum ConstantTime {
    public static func equal<A: Collection, B: Collection>(_ a: A, _ b: B) -> Bool
    where A.Element == UInt8, B.Element == UInt8 {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }
}

/// RFC 3339 times. Parsing accepts fractional seconds (Go's `time.Time`
/// marshals RFC 3339 with nanoseconds when they are non-zero) and numeric
/// offsets; formatting always produces whole-second UTC (`…Z`).
public enum RFC3339 {
    public static func parse(_ string: String) -> Date? {
        let u = Array(string.utf8)
        var i = 0
        func digits(_ n: Int) -> Int? {
            guard i + n <= u.count else { return nil }
            var v = 0
            for k in 0..<n {
                let c = u[i + k]
                guard c >= 0x30 && c <= 0x39 else { return nil }
                v = v * 10 + Int(c - 0x30)
            }
            i += n
            return v
        }
        func expect(_ set: [UInt8]) -> Bool {
            guard i < u.count, set.contains(u[i]) else { return false }
            i += 1
            return true
        }
        guard let year = digits(4), expect([0x2d]), let month = digits(2), expect([0x2d]), let day = digits(2),
              expect([0x54, 0x74, 0x20]), // T t space
              let hour = digits(2), expect([0x3a]), let minute = digits(2), expect([0x3a]), let second = digits(2)
        else { return nil }
        guard (1...12).contains(month), day >= 1, day <= daysIn(month: month, year: year),
              hour <= 23, minute <= 59, second <= 59 else { return nil }
        var fraction = 0.0
        if i < u.count, u[i] == 0x2e {
            i += 1
            var scale = 0.1
            var n = 0
            while i < u.count, u[i] >= 0x30, u[i] <= 0x39 {
                fraction += Double(u[i] - 0x30) * scale
                scale /= 10
                i += 1
                n += 1
            }
            guard n > 0 else { return nil }
        }
        guard i < u.count else { return nil }
        var offset = 0
        if u[i] == 0x5a || u[i] == 0x7a { // Z z
            i += 1
        } else if u[i] == 0x2b || u[i] == 0x2d { // + -
            let sign = u[i] == 0x2d ? -1 : 1
            i += 1
            guard let oh = digits(2), expect([0x3a]), let om = digits(2), oh <= 23, om <= 59 else { return nil }
            offset = sign * (oh * 3600 + om * 60)
        } else {
            return nil
        }
        guard i == u.count else { return nil }
        let days = daysFromCivil(year: year, month: month, day: day)
        let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset
        return Date(timeIntervalSince1970: TimeInterval(secs) + fraction)
    }

    public static func format(_ date: Date) -> String {
        let t = Int(floor(date.timeIntervalSince1970))
        var days = t / 86_400
        var rem = t % 86_400
        if rem < 0 { rem += 86_400; days -= 1 }
        let (y, m, d) = civilFromDays(days)
        func p(_ v: Int, _ w: Int) -> String {
            let s = String(v)
            return s.count >= w ? s : String(repeating: "0", count: w - s.count) + s
        }
        return "\(p(y, 4))-\(p(m, 2))-\(p(d, 2))T\(p(rem / 3600, 2)):\(p(rem % 3600 / 60, 2)):\(p(rem % 60, 2))Z"
    }

    private static func daysIn(month: Int, year: Int) -> Int {
        switch month {
        case 2: return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 ? 29 : 28
        case 4, 6, 9, 11: return 30
        default: return 31
        }
    }

    // Howard Hinnant's civil-calendar algorithms (proleptic Gregorian).
    private static func daysFromCivil(year: Int, month: Int, day: Int) -> Int {
        let y = month <= 2 ? year - 1 : year
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }

    private static func civilFromDays(_ days: Int) -> (Int, Int, Int) {
        let z = days + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp < 10 ? mp + 3 : mp - 9
        return (yoe + era * 400 + (m <= 2 ? 1 : 0), m, d)
    }
}

/// JSON coders configured for the contracts: RFC 3339 dates, unescaped slashes
/// (standard base64 contains `/`), sorted keys for stable output.
public enum HCGJSON {
    public static func decoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let s = try c.decode(String.self)
            guard let date = RFC3339.parse(s) else {
                throw DecodingError.dataCorruptedError(in: c, debugDescription: "not an RFC 3339 time: \(s)")
            }
            return date
        }
        return d
    }

    public static func encoder(pretty: Bool = false) -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .custom { date, encoder in
            var c = encoder.singleValueContainer()
            try c.encode(RFC3339.format(date))
        }
        var f: JSONEncoder.OutputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        if pretty { f.insert(.prettyPrinted) }
        e.outputFormatting = f
        return e
    }
}

// MARK: - lenient decoding

/// Types with an "empty" value used when a field is missing or `null`.
///
/// The Go side encodes a nil slice as `null` and drops `omitempty` fields, so
/// lists, free-text details and counters decode leniently. Identity fields
/// (`format`, `keyId`, `payload`, ids) stay strict.
public protocol LenientDefault {
    static var lenientDefault: Self { get }
}

extension Array: LenientDefault { public static var lenientDefault: [Element] { [] } }
extension Dictionary: LenientDefault { public static var lenientDefault: [Key: Value] { [:] } }
extension String: LenientDefault { public static var lenientDefault: String { "" } }
extension Bool: LenientDefault { public static var lenientDefault: Bool { false } }
extension Int: LenientDefault { public static var lenientDefault: Int { 0 } }
extension Int64: LenientDefault { public static var lenientDefault: Int64 { 0 } }
extension UInt64: LenientDefault { public static var lenientDefault: UInt64 { 0 } }

/// A field that decodes `null` or a missing key as its empty value.
@propertyWrapper
public struct Lenient<Value: Codable & LenientDefault>: Codable {
    public var wrappedValue: Value

    public init(wrappedValue: Value) { self.wrappedValue = wrappedValue }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        wrappedValue = c.decodeNil() ? Value.lenientDefault : try c.decode(Value.self)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(wrappedValue)
    }
}

extension Lenient: Equatable where Value: Equatable {}
extension Lenient: Hashable where Value: Hashable {}
extension Lenient: Sendable where Value: Sendable {}

extension KeyedDecodingContainer {
    public func decode<V>(_ type: Lenient<V>.Type, forKey key: Key) throws -> Lenient<V> {
        try decodeIfPresent(type, forKey: key) ?? Lenient(wrappedValue: V.lenientDefault)
    }
}

/// Any JSON value, for fields whose shape the contract leaves open.
public enum JSONValue: Codable, Hashable, Sendable, CustomStringConvertible {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    /// Plain text: a string as itself; an object's `message`/`detail`/`error`
    /// field if present; otherwise compact JSON.
    public var description: String {
        switch self {
        case .string(let s): return s
        case .object(let o):
            for k in ["message", "detail", "error", "title"] {
                if case .string(let s)? = o[k] {
                    if case .string(let code)? = o["code"] { return "\(code): \(s)" }
                    return s
                }
            }
            fallthrough
        default:
            let data = (try? HCGJSON.encoder().encode(self)) ?? Data()
            return String(decoding: data, as: UTF8.self)
        }
    }
}
