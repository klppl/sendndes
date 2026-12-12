package passphrase

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestSharedPassphrasePolicy(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testvectors/passphrase-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		EffSHA256, CommonSHA256, SwedishSHA256, UnicodeSHA256 string
		Cases                                                 []struct {
			Name, Passphrase, Refusal string
			Bits                      int
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(wordList))); got != vectors.EffSHA256 {
		t.Fatalf("embedded EFF digest = %s", got)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(commonList))); got != vectors.CommonSHA256 {
		t.Fatalf("embedded common-password digest = %s", got)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(swedishList))); got != vectors.SwedishSHA256 {
		t.Fatalf("embedded Swedish wordlist digest = %s", got)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(unicodeList))); got != vectors.UnicodeSHA256 {
		t.Fatalf("embedded Unicode letter table digest = %s", got)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("missing policy cases")
	}
	for _, v := range vectors.Cases {
		t.Run(v.Name, func(t *testing.T) {
			if bits, refusal := Assess(v.Passphrase); bits != v.Bits || refusal != v.Refusal {
				t.Fatalf("got (%d, %q), want (%d, %q)", bits, refusal, v.Bits, v.Refusal)
			}
		})
	}
}

func TestGenerate(t *testing.T) {
	if len(words) != 7772 || len(dictionary) != 7772 {
		t.Fatal("EFF list must have 7,772 distinct words")
	}
	for _, word := range words {
		if strings.ContainsRune(word, '-') {
			t.Error("generator wordlist contains a separator")
		}
	}
	phrase, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(phrase, "-")
	if len(parts) != 6 {
		t.Fatal("generator must draw six words")
	}
	for _, word := range parts {
		if !dictionary[word] {
			t.Fatal("generator picked a word outside the EFF list")
		}
	}
}
