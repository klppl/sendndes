import Foundation
import Testing
@testable import NdesCore

private struct PassphraseVectors: Decodable {
    let effSHA256: String
    let commonSHA256: String
    let swedishSHA256: String
    let unicodeSHA256: String
    let cases: [Example]

    struct Example: Decodable {
        let name: String
        let passphrase: String
        let bits: Int
        let refusal: String?
    }
}

@Suite struct PassphrasePolicyTests {
    @Test func sharedPassphrasePolicy() throws {
        let vectors = try JSONDecoder().decode(PassphraseVectors.self, from: vfile("passphrase-policy.json"))
        #expect(sha256hex(PassphrasePolicy.listData("eff-large")) == vectors.effSHA256)
        #expect(sha256hex(PassphrasePolicy.listData("common-passwords")) == vectors.commonSHA256)
        #expect(sha256hex(PassphrasePolicy.listData("swedish-words")) == vectors.swedishSHA256)
        #expect(sha256hex(PassphrasePolicy.listData("unicode-letters")) == vectors.unicodeSHA256)
        #expect(!vectors.cases.isEmpty)
        for example in vectors.cases {
            let result = PassphrasePolicy.assess(example.passphrase)
            #expect(result.bits == example.bits, "\(example.name)")
            #expect(result.refusal == example.refusal, "\(example.name)")
        }
    }

    @Test func generate() {
        let words = Set(String(decoding: PassphrasePolicy.listData("eff-large"), as: UTF8.self).split(separator: "\n"))
        #expect(words.count == 7772)
        #expect(words.allSatisfy { !$0.contains("-") })
        let parts = PassphrasePolicy.generate().split(separator: "-", omittingEmptySubsequences: false)
        #expect(parts.count == 6)
        #expect(parts.allSatisfy(words.contains))
    }
}
