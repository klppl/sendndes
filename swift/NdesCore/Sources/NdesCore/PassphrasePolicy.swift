import Foundation

/// Policy for setting a new vault passphrase. Must match PassphraseData/policy.go.
public enum PassphrasePolicy {
    public struct Assessment: Sendable {
        public let bits: Int
        public let refusal: String?
    }

    private static let resourceBundle = Bundle.main.url(forResource: "NdesCore_NdesCore", withExtension: "bundle")
        .flatMap(Bundle.init(url:)) ?? Bundle.module

    static func listData(_ name: String) -> Data {
        guard let url = resourceBundle.url(forResource: name, withExtension: "txt"),
              let data = try? Data(contentsOf: url) else {
            preconditionFailure("Missing bundled passphrase data: \(name)")
        }
        return data
    }

    private static let words = String(decoding: listData("eff-large"), as: UTF8.self)
        .split(separator: "\n").map(String.init)
    private static let dictionary = Set(words)
    private static let swedish = Set(String(decoding: listData("swedish-words"), as: UTF8.self)
        .split(separator: "\n").map(String.init))

    private struct ScalarRange {
        let first: UInt32
        let last: UInt32
        let lowerDelta: Int
        let letter: Bool
    }

    // The same Unicode 17 ranges supply simple lowercase and letter categories
    // in Go and Swift, independently of the OS Unicode release.
    private static let unicodeRanges = String(decoding: listData("unicode-letters"), as: UTF8.self)
        .split(separator: "\n").map { line in
            let values = line.split(separator: " ").map { Int($0)! }
            return ScalarRange(first: UInt32(values[0]), last: UInt32(values[1]),
                               lowerDelta: values[2], letter: values[3] == 1)
        }

    private static func scalarInfo(_ scalar: UInt32) -> ScalarRange? {
        var low = 0
        var high = unicodeRanges.count
        while low < high {
            let mid = low + (high - low) / 2
            if unicodeRanges[mid].last < scalar { low = mid + 1 }
            else { high = mid }
        }
        guard low < unicodeRanges.count, unicodeRanges[low].first <= scalar else { return nil }
        return unicodeRanges[low]
    }

    private static let common: [String: Int] = {
        let entries = String(decoding: listData("common-passwords"), as: UTF8.self)
            .lowercased().components(separatedBy: "\n")
        var costs: [String: Int] = [:]
        for (rank, word) in entries.enumerated() where !word.isEmpty && costs[word] == nil {
            costs[word] = min(12, max(6, Int.bitWidth - rank.leadingZeroBitCount))
        }
        for word in "sendndes sendnudes ndes nudes vault correcthorsebatterystaple thequickbrownfoxjumpsoverthelazydog"
            .split(separator: " ") {
            costs[String(word)] = 6
        }
        for word in "and the for are was not but you with from that your".split(separator: " ") {
            costs[String(word)] = 4
        }
        return costs
    }()

    /// Six independent uniform draws from the OS CSPRNG. Reject the extra values
    /// beyond the largest multiple of the word count to avoid modulo bias.
    public static func generate() -> String {
        var rng = SystemRandomNumberGenerator()
        let count = UInt64(words.count)
        let limit = UInt64.max - UInt64.max % count
        return (0..<6).map { _ in
            var value: UInt64
            repeat { value = rng.next() } while value >= limit
            return words[Int(value % count)]
        }.joined(separator: "-")
    }

    private static let minimumLength = 12
    private static let minimumBits = 60
    private static let scanLimit = 128
    private static let patternLimit = 32

    private struct Patterns: OptionSet {
        let rawValue: UInt8
        static let commonPassword = Self(rawValue: 1 << 0)
        static let dictionaryWord = Self(rawValue: 1 << 1)
        static let repetition = Self(rawValue: 1 << 2)
        static let sequence = Self(rawValue: 1 << 3)
        static let date = Self(rawValue: 1 << 4)
    }

    private struct Estimate {
        var bits: Int
        var seen: Patterns = []
    }

    public static func assess(_ input: String) -> Assessment {
        guard !input.unicodeScalars.contains(where: { $0.value == 10 || $0.value == 13 }) else {
            return Assessment(bits: 0, refusal: "Use valid Unicode without line breaks.")
        }
        let normalized = input.precomposedStringWithCanonicalMapping.unicodeScalars
        guard normalized.count >= minimumLength else {
            return Assessment(bits: 0, refusal: "Use at least 12 characters.")
        }
        let (text, mixed) = scoringText(normalized.prefix(scanLimit).map(\.value))
        let compact = string(text.filter { !separator($0) })
        if let cost = commonCost(compact) {
            return Assessment(bits: cost, refusal: "That passphrase is too common.")
        }

        // Four distinct EFF words have ~52 bits if sampled independently.
        // Accept this explicit policy exception while counting repeated words once.
        let tokens = text.split(whereSeparator: separator).map(string)
        if !tokens.isEmpty && tokens.allSatisfy(dictionary.contains) {
            let distinct = Set(tokens).count
            let bits = distinct * 13
            if distinct >= 4 { return Assessment(bits: bits, refusal: nil) }
            if distinct < tokens.count {
                return Assessment(bits: bits, refusal: "Avoid repeating words or characters.")
            }
            return Assessment(bits: bits, refusal: "Use more randomly chosen words.")
        }

        let result = score(text, mixed: mixed)
        if result.bits >= minimumBits { return Assessment(bits: result.bits, refusal: nil) }
        let reason: String
        if !result.seen.intersection([.commonPassword, .dictionaryWord]).isEmpty && result.seen.contains(.date) {
            reason = "Adding a year or date to a common word is easy to guess."
        } else if result.seen.contains(.commonPassword) {
            reason = "That passphrase uses a common password or app name."
        } else if result.seen.contains(.repetition) {
            reason = "Avoid repeating words or characters."
        } else if result.seen.contains(.sequence) {
            reason = "Avoid alphabet, number or keyboard sequences."
        } else if result.seen.contains(.date) {
            reason = "Avoid using years or dates."
        } else if result.seen.contains(.dictionaryWord) {
            reason = "Use more randomly chosen words."
        } else {
            reason = "Use a longer, less predictable passphrase."
        }
        return Assessment(bits: result.bits, refusal: reason)
    }

    // The working alphabet is NFC Unicode scalars.
    private static func string<S: Collection>(_ part: S) -> String where S.Element == UInt32 {
        String(String.UnicodeScalarView(part.map { Unicode.Scalar($0)! }))
    }

    private static func separator(_ c: UInt32) -> Bool { c == 32 || c == 45 || c == 95 }
    private static func digit(_ c: UInt32) -> Bool { (48...57).contains(c) }

    // Record diversity before lowercasing erases case. Normalize one run at a
    // time so the flag stays aligned even when case conversion changes NFC length.
    private static func scoringText(_ raw: [UInt32]) -> ([UInt32], [Bool]) {
        let upper = 1 << 0, lower = 1 << 1, number = 1 << 2, symbol = 1 << 3
        var text: [UInt32] = []
        var mixed: [Bool] = []
        var start = 0
        while start < raw.count {
            if separator(raw[start]) {
                text.append(raw[start])
                mixed.append(false)
                start += 1
                continue
            }
            var run: [UInt32] = []
            var classes = 0
            while start < raw.count && !separator(raw[start]) {
                let c = raw[start]
                let info = scalarInfo(c)
                let delta = info?.lowerDelta ?? 0
                if digit(c) { classes |= number }
                else if info?.letter == true { classes |= delta == 0 ? lower : upper }
                else { classes |= symbol }
                run.append(UInt32(Int(c) + delta))
                start += 1
            }
            let folded = string(run).precomposedStringWithCanonicalMapping.unicodeScalars
            text.append(contentsOf: folded.map(\.value))
            mixed.append(contentsOf: repeatElement(classes.nonzeroBitCount >= 3, count: folded.count))
        }
        return (text, mixed)
    }

    private static func leet(_ c: UInt32, one: UInt32) -> UInt32 {
        switch c {
        case 49: return one      // 1 → i or l
        case 33: return 105      // ! → i
        case 48: return 111      // 0 → o
        case 51: return 101      // 3 → e
        case 52, 64: return 97   // 4, @ → a
        case 53, 36: return 115  // 5, $ → s
        case 55, 43: return 116  // 7, + → t
        case 56: return 98       // 8 → b
        case 57: return 103      // 9 → g
        default: return c
        }
    }

    private static func commonCost(_ s: String) -> Int? {
        commonCost(s, string(s.unicodeScalars.map { leet($0.value, one: 105) }),
                   string(s.unicodeScalars.map { leet($0.value, one: 108) }))
    }

    private static func commonCost(_ plain: String, _ leetI: String, _ leetL: String) -> Int? {
        let cost = min(common[plain] ?? Int.max, common[leetI] ?? Int.max, common[leetL] ?? Int.max)
        return cost == Int.max ? nil : cost
    }

    private static let sequenceRows = ("abcdefghijklmnopqrstuvwxyz 0123456789 qwertyuiop asdfghjkl zxcvbnm " +
        "zyxwvutsrqponmlkjihgfedcba 9876543210 poiuytrewq lkjhgfdsa mnbvcxz " +
        "1qaz 2wsx 3edc 4rfv 5tgb 6yhn 7ujm zaq1 xsw2 cde3 vfr4 bgt5 nhy6 mju7").split(separator: " ")

    // Find the cheapest partition into recognizable patterns and individual
    // characters. Pattern widths and the prefix examined are bounded for live UI.
    private static func score(_ text: [UInt32], mixed: [Bool]) -> Estimate {
        var best = Array(repeating: Estimate(bits: -1), count: text.count + 1)
        best[0].bits = 0
        let leetI = text.map { leet($0, one: 105) }
        let leetL = text.map { leet($0, one: 108) }
        for (start, c) in text.enumerated() {
            let bits: Int
            if separator(c) { bits = 0 }
            else if mixed[start] { bits = 4 }
            else if digit(c) || scalarInfo(c)?.letter == true { bits = 3 }
            else if c < 128 { bits = 2 }
            else { bits = 4 }
            addEstimate(&best, start, start + 1, bits)
            let last = min(start + patternLimit, text.count)
            for end in (start + 3)..<(max(start + 3, last + 1)) {
                let part = text[start..<end]
                let s = string(part)
                let i = string(leetI[start..<end])
                let l = string(leetL[start..<end])
                if let cost = commonCost(s, i, l) {
                    addEstimate(&best, start, end, cost, .commonPassword)
                }
                if dictionary.contains(s) || dictionary.contains(i) || dictionary.contains(l) {
                    addEstimate(&best, start, end, 13, .dictionaryWord)
                }
                if swedish.contains(s) || swedish.contains(i) || swedish.contains(l) {
                    addEstimate(&best, start, end, 8, .dictionaryWord)
                }
                if sequenceRows.contains(where: { $0.contains(s) }) {
                    addEstimate(&best, start, end, 7, .sequence)
                }
                if isDate(part) {
                    addEstimate(&best, start, end, part.count == 4 ? 8 : 15, .date)
                }
            }
            for period in 1..<(min(patternLimit, (text.count - start) / 2) + 1) {
                var end = start + period
                while end < text.count && text[end] == text[end - period] { end += 1 }
                end -= (end - start) % period
                if end - start >= max(3, period * 2) {
                    let base = string(text[start..<start + period])
                    var baseBits = period * 4
                    if let cost = commonCost(base) { baseBits = min(baseBits, cost) }
                    else if dictionary.contains(base) { baseBits = min(baseBits, 13) }
                    addEstimate(&best, start, end, baseBits + 4, .repetition)
                }
            }
        }
        return best[text.count]
    }

    private static func addEstimate(_ best: inout [Estimate], _ start: Int, _ end: Int,
                                    _ cost: Int, _ found: Patterns = []) {
        let next = Estimate(bits: best[start].bits + cost, seen: best[start].seen.union(found))
        if best[end].bits < 0 || next.bits < best[end].bits {
            best[end] = next
        } else if next.bits == best[end].bits {
            best[end].seen.formUnion(next.seen)
        }
    }

    private static func isDate(_ part: ArraySlice<UInt32>) -> Bool {
        var digits = 0
        var dividers = 0
        for i in part.indices {
            let c = part[i]
            if digit(c) {
                digits += 1
            } else if (c == 47 || c == 45 || c == 46) && i > part.startIndex && i < part.endIndex - 1
                        && digit(part[i - 1]) && digit(part[i + 1]) {
                dividers += 1
            } else {
                return false
            }
        }
        if digits == 4 && dividers == 0 {
            let first = part[part.startIndex]
            let second = part[part.startIndex + 1]
            return (first == 49 && second == 57) || (first == 50 && second == 48)
        }
        return (6...8).contains(digits) && (dividers == 0 || dividers == 2)
    }
}
