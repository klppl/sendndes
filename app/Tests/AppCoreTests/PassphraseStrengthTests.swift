import XCTest
@testable import AppCore

final class PassphraseStrengthTests: XCTestCase {
    private func level(_ s: String) -> PassphraseStrength.Level { PassphraseStrength.assess(s).level }

    func testLevels() {
        XCTAssertEqual(level("password"), .weak)
        XCTAssertEqual(level("Ab1!"), .weak)                     // too short
        XCTAssertEqual(level("aaaaaaaaaaaaaaaaaaaa"), .weak)     // one character over and over
        XCTAssertEqual(level("Password1"), .medium)
        XCTAssertEqual(level("!Hangranka1"), .strong)
        XCTAssertEqual(level("lumping-habitant-prancing-aliens-overspend-curtain"), .naughty)
    }

    func testTips() {
        XCTAssertEqual(PassphraseStrength.assess("Password1").tip, "Make it at least 12 characters.")
        XCTAssertEqual(PassphraseStrength.assess("lowercaseone").tip, "Mix in capitals, numbers or symbols.")
        XCTAssertNil(PassphraseStrength.assess("!Hangranka1").tip)
    }
}
