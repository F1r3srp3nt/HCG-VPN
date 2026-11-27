import Foundation
import XCTest
@testable import HCGVPNKit

final class InvitationTests: XCTestCase {
    let now = RFC3339.parse("2026-11-27T12:00:00Z")!

    func make(v: Int = 1, api: String = "https://192.0.2.1:7443", code: String = "Q7RM-4KXP-9TDA-H2WC",
              fp: String = TestData.fp, ws: String = "unimatch", exp: String = "2026-11-27T12:15:00Z") -> String {
        let json = """
        {"v":\(v),"api":"\(api)","code":"\(code)","fp":"\(fp)","ws":"\(ws)","wsName":"Unimatch Collaborators","exp":"\(exp)"}
        """
        return "hcgvpn1:" + Base64URL.encode(Data(json.utf8))
    }

    func testValidInvitation() throws {
        let inv = try Invitation.parse(make(), now: now)
        XCTAssertEqual(inv.v, 1)
        XCTAssertEqual(inv.api, "https://192.0.2.1:7443")
        XCTAssertEqual(inv.code, "Q7RM-4KXP-9TDA-H2WC")
        XCTAssertEqual(inv.fp, TestData.fp)
        XCTAssertEqual(inv.ws, "unimatch")
        XCTAssertEqual(inv.wsName, "Unimatch Collaborators")
        XCTAssertEqual(inv.exp, RFC3339.parse("2026-11-27T12:15:00Z"))
        XCTAssertEqual(inv.apiURL?.host, "192.0.2.1")
        XCTAssertEqual(inv.tlsFingerprint?.hex, TestData.fp)
    }

    func testSurroundingWhitespaceIsIgnored() throws {
        XCTAssertNoThrow(try Invitation.parse("  \n" + make() + "\n ", now: now))
    }

    func testDescriptionNeverContainsCode() throws {
        let inv = try Invitation.parse(make(), now: now)
        XCTAssertFalse(inv.description.contains("Q7RM"))
        XCTAssertFalse(String(reflecting: inv).contains("Q7RM"))
        XCTAssertFalse("\(inv)".contains("Q7RM"))
        let req = EnrollRequest(code: inv.code, publicKey: "pk", deviceName: "Mac")
        XCTAssertFalse(req.description.contains("Q7RM"))
    }

    func testRoundTripEncoding() throws {
        let inv = try Invitation.parse(make(), now: now)
        let again = try Invitation.parse(try inv.encoded(), now: now)
        XCTAssertEqual(inv, again)
    }

    func testRejectsWrongPrefix() {
        XCTAssertThrowsError(try Invitation.parse(make().replacingOccurrences(of: "hcgvpn1:", with: "hcgvpn2:"), now: now)) {
            XCTAssertEqual($0 as? InvitationError, .notAnInvitation)
        }
        XCTAssertThrowsError(try Invitation.parse("", now: now)) { XCTAssertEqual($0 as? InvitationError, .notAnInvitation) }
    }

    func testRejectsBadBase64() {
        XCTAssertThrowsError(try Invitation.parse("hcgvpn1:", now: now)) { XCTAssertEqual($0 as? InvitationError, .badEncoding) }
        XCTAssertThrowsError(try Invitation.parse("hcgvpn1:abc$def", now: now)) { XCTAssertEqual($0 as? InvitationError, .badEncoding) }
        // standard-alphabet characters are not base64url
        XCTAssertThrowsError(try Invitation.parse("hcgvpn1:ab+/", now: now)) { XCTAssertEqual($0 as? InvitationError, .badEncoding) }
    }

    func testRejectsBadJSON() {
        let s = "hcgvpn1:" + Base64URL.encode(Data("not json".utf8))
        XCTAssertThrowsError(try Invitation.parse(s, now: now)) { XCTAssertEqual($0 as? InvitationError, .badJSON) }
        let missing = "hcgvpn1:" + Base64URL.encode(Data(#"{"v":1}"#.utf8))
        XCTAssertThrowsError(try Invitation.parse(missing, now: now)) { XCTAssertEqual($0 as? InvitationError, .badJSON) }
    }

    func testRejectsVersionOtherThanOne() {
        for v in [0, 2, -1] {
            XCTAssertThrowsError(try Invitation.parse(make(v: v), now: now)) {
                XCTAssertEqual($0 as? InvitationError, .unsupportedVersion(v))
            }
        }
    }

    func testRejectsNonHTTPSAPI() {
        for api in ["http://192.0.2.1:7443", "ftp://x", "192.0.2.1:7443", "https://", "wss://192.0.2.1",
                    "HTTPS://192.0.2.1:7443", "https://user:pw@192.0.2.1:7443"] {
            XCTAssertThrowsError(try Invitation.parse(make(api: api), now: now), api) {
                XCTAssertEqual($0 as? InvitationError, .apiNotHTTPS, api)
            }
        }
    }

    func testRejectsBadFingerprint() {
        let bad = [
            "",
            String(repeating: "a", count: 63),
            String(repeating: "a", count: 65),
            String(repeating: "g", count: 64),
            String(repeating: "AB", count: 32), // contract form is lowercase
            String(repeating: "ab", count: 31) + "a:",
        ]
        for fp in bad {
            XCTAssertThrowsError(try Invitation.parse(make(fp: fp), now: now), fp) {
                XCTAssertEqual($0 as? InvitationError, .badFingerprint, fp)
            }
        }
    }

    func testRejectsExpired() {
        XCTAssertThrowsError(try Invitation.parse(make(exp: "2026-11-27T11:59:59Z"), now: now)) {
            guard case .expired? = $0 as? InvitationError else { return XCTFail("\($0)") }
        }
        // exactly now is not in the future
        XCTAssertThrowsError(try Invitation.parse(make(exp: "2026-11-27T12:00:00Z"), now: now))
        XCTAssertNoThrow(try Invitation.parse(make(exp: "2026-11-27T12:00:01Z"), now: now))
    }

    func testRejectsEmptyCodeOrWorkspace() {
        XCTAssertThrowsError(try Invitation.parse(make(code: ""), now: now)) {
            XCTAssertEqual($0 as? InvitationError, .missingField("code"))
        }
        XCTAssertThrowsError(try Invitation.parse(make(ws: ""), now: now)) {
            XCTAssertEqual($0 as? InvitationError, .missingField("ws"))
        }
    }
}
