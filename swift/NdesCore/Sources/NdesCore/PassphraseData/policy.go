// Package passphrase estimates the strength of new vault passphrases.
package passphrase

import (
	"crypto/rand"
	_ "embed"
	"math/big"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

//go:embed eff-large.txt
var wordList string

//go:embed common-passwords.txt
var commonList string

//go:embed swedish-words.txt
var swedishList string

//go:embed unicode-letters.txt
var unicodeList string

var words = strings.Fields(wordList)
var dictionary = wordSet(words)
var swedish = wordSet(strings.Fields(swedishList))
var common = commonCosts()

type unicodeRange struct {
	first, last, lowerDelta rune
	letter                  bool
}

// The same Unicode 17 ranges supply simple lowercase and letter categories
// in Go and Swift, independently of the OS Unicode release.
var unicodeRanges = func() []unicodeRange {
	var ranges []unicodeRange
	for _, line := range strings.Split(strings.TrimSpace(unicodeList), "\n") {
		fields := strings.Fields(line)
		var values [4]int
		for i := range values {
			value, err := strconv.Atoi(fields[i])
			if err != nil {
				panic(err)
			}
			values[i] = value
		}
		ranges = append(ranges, unicodeRange{rune(values[0]), rune(values[1]), rune(values[2]), values[3] == 1})
	}
	return ranges
}()

func scalarInfo(c rune) unicodeRange {
	i := sort.Search(len(unicodeRanges), func(i int) bool { return unicodeRanges[i].last >= c })
	if i < len(unicodeRanges) && unicodeRanges[i].first <= c {
		return unicodeRanges[i]
	}
	return unicodeRange{}
}

func commonCosts() map[string]int {
	costs := make(map[string]int)
	for rank, word := range strings.Split(strings.ToLower(commonList), "\n") {
		if word != "" && costs[word] == 0 {
			// Limit the effect of short dictionary fragments and cap the
			// cost even for passwords near the bottom of the list.
			costs[word] = min(12, max(6, bits.Len(uint(rank))))
		}
	}
	for _, word := range strings.Fields("sendndes sendnudes ndes nudes vault correcthorsebatterystaple thequickbrownfoxjumpsoverthelazydog") {
		costs[word] = 6
	}
	for _, word := range strings.Fields("and the for are was not but you with from that your") {
		costs[word] = 4
	}
	return costs
}

func wordSet(list []string) map[string]bool {
	result := make(map[string]bool, len(list))
	for _, word := range list {
		result[word] = true
	}
	return result
}

// Generate draws six independent words using crypto/rand.Int's rejection sampling.
func Generate() (string, error) {
	var phrase [6]string
	size := big.NewInt(int64(len(words)))
	for i := range phrase {
		index, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", err
		}
		phrase[i] = words[index.Int64()]
	}
	return strings.Join(phrase[:], "-"), nil
}

const (
	minimumLength = 12
	minimumBits   = 60
	scanLimit     = 128
	patternLimit  = 32
)

type patterns uint8

const (
	commonPassword patterns = 1 << iota
	dictionaryWord
	repetition
	sequence
	date
)

type estimate struct {
	bits int
	seen patterns
}

// Assess returns an estimated bit count and a refusal reason, if any. This
// policy must match PassphrasePolicy.swift. Only the estimator lowercases.
func Assess(input string) (int, string) {
	if !utf8.ValidString(input) || strings.ContainsAny(input, "\r\n") {
		return 0, "Use valid Unicode without line breaks."
	}
	input = norm.NFC.String(input)
	if utf8.RuneCountInString(input) < minimumLength {
		return 0, "Use at least 12 characters."
	}
	raw := make([]rune, 0, scanLimit)
	for _, c := range input {
		raw = append(raw, c)
		if len(raw) == scanLimit {
			break
		}
	}
	text, mixed := scoringText(raw)

	compact := strings.Map(func(c rune) rune {
		if separator(c) {
			return -1
		}
		return c
	}, string(text))
	if cost := commonCost(compact, leet(compact, 'i'), leet(compact, 'l')); cost != 0 {
		return cost, "That passphrase is too common."
	}

	// Four distinct whole EFF words have ~52 bits if sampled independently.
	// Accept this explicit policy exception while counting repeated words once.
	if tokens := strings.FieldsFunc(string(text), separator); len(tokens) > 0 {
		distinct := make(map[string]bool)
		for _, token := range tokens {
			if !dictionary[token] {
				distinct = nil
				break
			}
			distinct[token] = true
		}
		if distinct != nil {
			bits := len(distinct) * 13
			if len(distinct) >= 4 {
				return bits, ""
			}
			if len(distinct) < len(tokens) {
				return bits, "Avoid repeating words or characters."
			}
			return bits, "Use more randomly chosen words."
		}
	}

	result := score(text, mixed)
	if result.bits >= minimumBits {
		return result.bits, ""
	}
	switch {
	case result.seen&(commonPassword|dictionaryWord) != 0 && result.seen&date != 0:
		return result.bits, "Adding a year or date to a common word is easy to guess."
	case result.seen&commonPassword != 0:
		return result.bits, "That passphrase uses a common password or app name."
	case result.seen&repetition != 0:
		return result.bits, "Avoid repeating words or characters."
	case result.seen&sequence != 0:
		return result.bits, "Avoid alphabet, number or keyboard sequences."
	case result.seen&date != 0:
		return result.bits, "Avoid using years or dates."
	case result.seen&dictionaryWord != 0:
		return result.bits, "Use more randomly chosen words."
	default:
		return result.bits, "Use a longer, less predictable passphrase."
	}
}

func separator(c rune) bool { return c == ' ' || c == '-' || c == '_' }

// Record diversity before lowercasing erases case. Normalize one run at a
// time so the flag stays aligned even when case conversion changes NFC length.
func scoringText(raw []rune) (text []rune, mixed []bool) {
	const (
		upper = 1 << iota
		lower
		number
		symbol
	)
	for start := 0; start < len(raw); {
		if separator(raw[start]) {
			text = append(text, raw[start])
			mixed = append(mixed, false)
			start++
			continue
		}
		end, classes := start, uint(0)
		for end < len(raw) && !separator(raw[end]) {
			c := raw[end]
			info := scalarInfo(c)
			switch {
			case digit(c):
				classes |= number
			case info.letter && info.lowerDelta != 0:
				classes |= upper
			case info.letter:
				classes |= lower
			default:
				classes |= symbol
			}
			raw[end] = c + info.lowerDelta
			end++
		}
		diverse := bits.OnesCount(classes) >= 3
		for _, c := range norm.NFC.String(string(raw[start:end])) {
			text = append(text, c)
			mixed = append(mixed, diverse)
		}
		start = end
	}
	return text, mixed
}

func leet(s string, one rune) string {
	return strings.Map(func(c rune) rune {
		switch c {
		case '1':
			return one
		case '!':
			return 'i'
		case '0':
			return 'o'
		case '3':
			return 'e'
		case '4', '@':
			return 'a'
		case '5', '$':
			return 's'
		case '7', '+':
			return 't'
		case '8':
			return 'b'
		case '9':
			return 'g'
		}
		return c
	}, s)
}

func commonCost(plain, leetI, leetL string) int {
	cost := common[plain]
	for _, form := range []string{leetI, leetL} {
		if candidate := common[form]; candidate != 0 && (cost == 0 || candidate < cost) {
			cost = candidate
		}
	}
	return cost
}

var sequenceRows = strings.Fields("abcdefghijklmnopqrstuvwxyz 0123456789 qwertyuiop asdfghjkl zxcvbnm " +
	"zyxwvutsrqponmlkjihgfedcba 9876543210 poiuytrewq lkjhgfdsa mnbvcxz " +
	"1qaz 2wsx 3edc 4rfv 5tgb 6yhn 7ujm zaq1 xsw2 cde3 vfr4 bgt5 nhy6 mju7")

// Find the cheapest partition into recognizable patterns and individual
// characters. Pattern widths and the prefix examined are bounded for live UI.
func score(text []rune, mixed []bool) estimate {
	best := make([]estimate, len(text)+1)
	for i := 1; i < len(best); i++ {
		best[i].bits = -1
	}
	leetI, leetL := []rune(leet(string(text), 'i')), []rune(leet(string(text), 'l'))
	for start, c := range text {
		bits := 4
		switch {
		case separator(c):
			bits = 0
		case mixed[start]:
			bits = 4
		case digit(c) || scalarInfo(c).letter:
			bits = 3
		case c < 128:
			bits = 2
		}
		addEstimate(best, start, start+1, bits, 0)
		for end := start + 3; end <= min(start+patternLimit, len(text)); end++ {
			part := text[start:end]
			s := string(part)
			i, l := string(leetI[start:end]), string(leetL[start:end])
			if cost := commonCost(s, i, l); cost != 0 {
				addEstimate(best, start, end, cost, commonPassword)
			}
			if dictionary[s] || dictionary[i] || dictionary[l] {
				addEstimate(best, start, end, 13, dictionaryWord)
			}
			if swedish[s] || swedish[i] || swedish[l] {
				addEstimate(best, start, end, 8, dictionaryWord)
			}
			for _, row := range sequenceRows {
				if strings.Contains(row, s) {
					addEstimate(best, start, end, 7, sequence)
					break
				}
			}
			if isDate(part) {
				addEstimate(best, start, end, 15, date)
				if len(part) == 4 {
					addEstimate(best, start, end, 8, date)
				}
			}
		}
		for period := 1; period <= min(patternLimit, (len(text)-start)/2); period++ {
			end := start + period
			for end < len(text) && text[end] == text[end-period] {
				end++
			}
			end -= (end - start) % period
			if end-start >= max(3, period*2) {
				base := string(text[start : start+period])
				baseBits := period * 4
				if cost := commonCost(base, leet(base, 'i'), leet(base, 'l')); cost != 0 {
					baseBits = min(baseBits, cost)
				} else if dictionary[base] {
					baseBits = min(baseBits, 13)
				}
				addEstimate(best, start, end, baseBits+4, repetition)
			}
		}
	}
	return best[len(text)]
}

func addEstimate(best []estimate, start, end, cost int, found patterns) {
	next := estimate{best[start].bits + cost, best[start].seen | found}
	if best[end].bits < 0 || next.bits < best[end].bits {
		best[end] = next
	} else if next.bits == best[end].bits {
		best[end].seen |= next.seen
	}
}

func digit(c rune) bool { return c >= '0' && c <= '9' }

func isDate(part []rune) bool {
	digits, dividers := 0, 0
	for i, c := range part {
		switch {
		case digit(c):
			digits++
		case (c == '/' || c == '-' || c == '.') && i > 0 && i < len(part)-1 &&
			digit(part[i-1]) && digit(part[i+1]):
			dividers++
		default:
			return false
		}
	}
	if digits == 4 && dividers == 0 {
		return (part[0] == '1' && part[1] == '9') || (part[0] == '2' && part[1] == '0')
	}
	return digits >= 6 && digits <= 8 && (dividers == 0 || dividers == 2)
}
