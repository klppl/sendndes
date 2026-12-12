import Foundation

/// The strength meter shown while choosing a passphrase: a plain length-and-character-mix estimate, like most
/// password forms. It only advises; any non-empty passphrase can be used. No word lists, no pattern guessing.
public enum PassphraseStrength {
    public enum Level: Int, CaseIterable, Sendable {
        case weak, medium, strong, naughty
    }

    public struct Result: Equatable, Sendable {
        public let level: Level
        /// length × log2(size of the character pool the passphrase draws from)
        public let bits: Int
        /// One quick way to do better, while it is weak or medium.
        public let tip: String?
    }

    public static func assess(_ passphrase: String) -> Result {
        let chars = Array(passphrase)
        var lower = false, upper = false, digit = false, symbol = false, other = false
        for c in chars {
            if c.isASCII {
                if c.isLowercase { lower = true } else if c.isUppercase { upper = true }
                else if c.isNumber { digit = true } else { symbol = true }
            } else {
                other = true
            }
        }
        let pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0)
        let bits = pool > 0 ? Int(Double(chars.count) * log2(Double(pool))) : 0

        var level: Level
        switch bits {
        case ..<45: level = .weak
        case ..<60: level = .medium
        case ..<80: level = .strong
        default: level = .naughty
        }
        // Very short, or one or two characters over and over: weak whatever the pool says.
        if chars.count < 8 || Set(chars).count < 4 { level = .weak }

        var tip: String?
        if level.rawValue < Level.strong.rawValue {
            let kinds = [lower, upper, digit, symbol || other].filter { $0 }.count
            if chars.count < 12 { tip = "Make it at least 12 characters." }
            else if kinds < 3 { tip = "Mix in capitals, numbers or symbols." }
            else { tip = "Make it longer." }
        }
        return Result(level: level, bits: bits, tip: tip)
    }
}
