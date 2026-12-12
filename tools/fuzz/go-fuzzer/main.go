package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klppl/sendndes/core"
)

type Worker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.Reader
}

func startWorker(binPath string, args ...string) (*Worker, error) {
	cmd := exec.Command(binPath, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Worker{cmd: cmd, stdin: stdin, stdout: stdout}, nil
}

func (w *Worker) Call(cmd byte, payload []byte) (status byte, data []byte, err error) {
	var hdr [5]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.stdin.Write(hdr[:]); err != nil {
		return 0, nil, fmt.Errorf("worker write header: %w", err)
	}
	if len(payload) > 0 {
		if _, err := w.stdin.Write(payload); err != nil {
			return 0, nil, fmt.Errorf("worker write payload: %w", err)
		}
	}
	var resHdr [5]byte
	if _, err := io.ReadFull(w.stdout, resHdr[:]); err != nil {
		return 0, nil, fmt.Errorf("worker read res header: %w", err)
	}
	status = resHdr[0]
	respLen := binary.BigEndian.Uint32(resHdr[1:5])
	data = make([]byte, respLen)
	if respLen > 0 {
		if _, err := io.ReadFull(w.stdout, data); err != nil {
			return 0, nil, fmt.Errorf("worker read res body: %w", err)
		}
	}
	return status, data, nil
}

func (w *Worker) Close() {
	_ = w.stdin.Close()
	_ = w.cmd.Wait()
}

func sha256Bytes(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func mutateBytes(src []byte, rng *rand.Rand) []byte {
	if len(src) == 0 {
		return []byte{byte(rng.Intn(256))}
	}
	b := bytes.Clone(src)
	op := rng.Intn(6)
	switch op {
	case 0:
		pos := rng.Intn(len(b))
		bit := rng.Intn(8)
		b[pos] ^= 1 << bit
	case 1:
		pos := rng.Intn(len(b))
		b[pos] = byte(rng.Intn(256))
	case 2:
		pos := rng.Intn(len(b))
		b = b[:pos]
	case 3:
		pos := rng.Intn(len(b) + 1)
		val := byte(rng.Intn(256))
		b = append(b[:pos], append([]byte{val}, b[pos:]...)...)
	case 4:
		if len(b) > 1 {
			pos := rng.Intn(len(b))
			b = append(b[:pos], b[pos+1:]...)
		}
	case 5:
		pos := rng.Intn(len(b))
		cnt := rng.Intn(len(b)-pos) + 1
		if rng.Intn(2) == 0 {
			for i := 0; i < cnt; i++ {
				b[pos+i] = 0
			}
		} else {
			for i := 0; i < cnt; i++ {
				b[pos+i] = byte(rng.Intn(256))
			}
		}
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type objSeed struct {
	name string
	data []byte
	id   core.FileID
}

func main() {
	workerFlag := flag.String("worker", "", "path to the built SwiftHarness binary")
	repoFlag := flag.String("repo", "../../..", "path to the Ndes repository root (for testvectors/)")
	cliFlag := flag.String("cli", "", "path to ndes CLI binary for real-process sample")
	swiftToolFlag := flag.String("swift-tool", "", "path to ndes-swift-tool binary for real-process sample")
	cliCasesFlag := flag.Int("cli-cases", 2000, "number of real-process sample cases")
	seedFlag := flag.Int64("seed", 0x5EED, "RNG seed of the library-mode run")
	classesFlag := flag.Bool("classes", true, "also require both sides to reject with the same error class")
	flag.Parse()
	if *workerFlag == "" && (*cliFlag == "" || *swiftToolFlag == "") {
		fmt.Println("usage: fuzzer [-worker <SwiftHarness>] [-cli <ndes> -swift-tool <ndes-swift-tool>] [-repo <repo root>]")
		os.Exit(2)
	}
	fmt.Println("=== Starting Ndes Differential Fuzzer (Go vs Swift) ===")

	repoDir := *repoFlag
	vaultJSONBytes, err := os.ReadFile(filepath.Join(repoDir, "testvectors/vault/vault.json"))
	if err != nil {
		fmt.Printf("FAIL: read vault.json: %v\n", err)
		os.Exit(1)
	}
	emptyObjBytes, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/objects/empty.obj"))
	tinyObjBytes, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/objects/tiny.obj"))
	exactObjBytes, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/objects/exact.obj"))
	inboxInbBytes, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/inbox/inbox.inb"))
	inboxObjBytes, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/inbox/inbox_ingested.obj"))

	vectorsData, _ := os.ReadFile(filepath.Join(repoDir, "testvectors/vectors.json"))
	var vecMap struct {
		Vault struct {
			RecoveryKey string `json:"recovery_key"`
			VK          string `json:"vk"`
		} `json:"vault"`
		State []struct {
			File string `json:"file"`
			Path string `json:"path"`
		} `json:"state"`
		Objects []struct {
			File   string `json:"file"`
			FileID string `json:"file_id"`
			Path   string `json:"path"`
		} `json:"objects"`
		Inbox []struct {
			File   string `json:"file"`
			FileID string `json:"file_id"`
			Path   string `json:"path"`
		} `json:"inbox"`
		RecoveryKeys []struct {
			Input string `json:"input"`
		} `json:"recovery_keys"`
	}
	_ = json.Unmarshal(vectorsData, &vecMap)

	var tinyID, emptyID, exactID, inboxID core.FileID
	for _, o := range vecMap.Objects {
		fid, _ := core.ParseFileID(o.FileID)
		if strings.HasSuffix(o.File, "tiny.obj") {
			tinyID = fid
		} else if strings.HasSuffix(o.File, "empty.obj") {
			emptyID = fid
		} else if strings.HasSuffix(o.File, "exact.obj") {
			exactID = fid
		}
	}
	if len(vecMap.Inbox) > 0 {
		inboxID, _ = core.ParseFileID(vecMap.Inbox[0].FileID)
	}

	objSeeds := []objSeed{
		{"empty", emptyObjBytes, emptyID},
		{"tiny", tinyObjBytes, tinyID},
		{"exact", exactObjBytes, exactID},
	}

	if *workerFlag != "" {
		// Both sides use the test-vector VK and the vault state of
		// testvectors/state/ (the harness loads the same files itself).
		vkHex := vecMap.Vault.VK
		var vkBytes [32]byte
		if n, err := hex.Decode(vkBytes[:], []byte(vkHex)); err != nil || n != 32 {
			fmt.Printf("FAIL: vectors.json vault.vk: %v\n", err)
			os.Exit(1)
		}
		vaultKeys, err := core.DeriveVaultKeys(vkBytes)
		if err != nil {
			fmt.Printf("FAIL: DeriveVaultKeys: %v\n", err)
			os.Exit(1)
		}
		absRepo, _ := filepath.Abs(repoDir)
		worker, err := startWorker(*workerFlag, vkHex, filepath.Join(absRepo, "testvectors"))
		if err != nil {
			fmt.Printf("FAIL: Cannot start Swift worker: %v\n", err)
			os.Exit(1)
		}
		defer worker.Close()

		type recSeed struct {
			data []byte
			id   core.FileID
		}
		var recSeeds []recSeed
		state := &core.State{}
		for _, r := range vecMap.State {
			data, err := os.ReadFile(filepath.Join(repoDir, "testvectors", r.File))
			if err != nil {
				fmt.Printf("FAIL: read %s: %v\n", r.File, err)
				os.Exit(1)
			}
			id, err := parseRecordPath(r.Path)
			if err != nil {
				fmt.Printf("FAIL: record path %s: %v\n", r.Path, err)
				os.Exit(1)
			}
			rec, err := core.OpenRecord(data, id, vaultKeys)
			if err != nil {
				fmt.Printf("FAIL: state record %s: %v\n", r.Path, err)
				os.Exit(1)
			}
			state.Add(id, rec)
			recSeeds = append(recSeeds, recSeed{data, id})
		}

		// The negative vectors of the inbox and record kinds, as extra seeds.
		var negVec struct {
			Negative []struct {
				Kind string `json:"kind"`
				File string `json:"file"`
				Path string `json:"path"`
			} `json:"negative"`
		}
		_ = json.Unmarshal(vectorsData, &negVec)
		var inboxNegatives, recNegatives []recSeed
		for _, n := range negVec.Negative {
			data, err := os.ReadFile(filepath.Join(repoDir, "testvectors", n.File))
			if err != nil {
				continue
			}
			switch n.Kind {
			case "inbox":
				if id, err := core.ParseInboxName(n.Path); err == nil {
					inboxNegatives = append(inboxNegatives, recSeed{data, id})
				}
			case "record":
				if id, err := parseRecordPath(n.Path); err == nil {
					recNegatives = append(recNegatives, recSeed{data, id})
				}
			}
		}
		if len(inboxNegatives) == 0 || len(recNegatives) == 0 || len(recSeeds) == 0 {
			fmt.Println("FAIL: no inbox or record vectors found")
			os.Exit(1)
		}

		rng := rand.New(rand.NewSource(*seedFlag))
		fmt.Printf("Seed: %#x\n", *seedFlag)

		var totalTests int64
		var totalMismatches int64
		var categoryStats = make(map[string]struct{ total, goAcc, swiftAcc, bothAcc int })

		runDiff := func(category string, cmd byte, payload []byte, goCheck func() ([]byte, error)) {
			atomic.AddInt64(&totalTests, 1)

			goOut, goErr := goCheck()
			goAccepted := (goErr == nil)

			swiftStatus, swiftData, err := worker.Call(cmd, payload)
			if err != nil {
				fmt.Printf("Worker IPC error in %s: %v\n", category, err)
				os.Exit(1)
			}
			swiftAccepted := (swiftStatus == 0)

			stat := categoryStats[category]
			stat.total++
			if goAccepted {
				stat.goAcc++
			}
			if swiftAccepted {
				stat.swiftAcc++
			}
			if goAccepted && swiftAccepted {
				stat.bothAcc++
			}
			categoryStats[category] = stat

			if goAccepted != swiftAccepted {
				atomic.AddInt64(&totalMismatches, 1)
				fmt.Printf("MISMATCH in %s: Go accepted=%v (err=%v), Swift accepted=%v (err=%s), payloadLen=%d\n",
					category, goAccepted, goErr, swiftAccepted, string(swiftData), len(payload))
				if totalMismatches >= 20 {
					fmt.Println("Too many mismatches, aborting early!")
					os.Exit(1)
				}
				return
			}

			if !goAccepted && *classesFlag && errorClass(goErr) != string(swiftData) {
				atomic.AddInt64(&totalMismatches, 1)
				fmt.Printf("CLASS MISMATCH in %s: Go %s (err=%v), Swift %s, payloadLen=%d\n",
					category, errorClass(goErr), goErr, string(swiftData), len(payload))
				if totalMismatches >= 20 {
					fmt.Println("Too many mismatches, aborting early!")
					os.Exit(1)
				}
				return
			}

			if goAccepted && swiftAccepted {
				if !bytes.Equal(goOut, swiftData) {
					atomic.AddInt64(&totalMismatches, 1)
					fmt.Printf("OUTPUT DIFFERENCE in %s: Go output != Swift output! Go sha=%x, Swift sha=%x\n",
						category, sha256Bytes(goOut), sha256Bytes(swiftData))
					if totalMismatches >= 20 {
						fmt.Println("Too many mismatches, aborting early!")
						os.Exit(1)
					}
				}
			}
		}

		start := time.Now()

		// 1. FUZZ vault.json (4,500 cases)
		fmt.Println("Fuzzing vault.json (4,500 cases)...")
		runDiff("vault.json", 1, vaultJSONBytes, func() ([]byte, error) {
			cfg, err := core.ParseConfig(vaultJSONBytes)
			if err != nil {
				return nil, err
			}
			return sha256Bytes(cfg.Marshal()), nil
		})

		for i := 0; i < 4499; i++ {
			var mutated []byte
			mode := rng.Intn(7)
			switch mode {
			case 0:
				mutated = mutateBytes(vaultJSONBytes, rng)
			case 1:
				s := string(vaultJSONBytes)
				insertions := []string{" ", "  ", "\t", "\n", "\r\n", "   "}
				pos := rng.Intn(len(s))
				mutated = []byte(s[:pos] + insertions[rng.Intn(len(insertions))] + s[pos:])
			case 2:
				s := string(vaultJSONBytes)
				extra := fmt.Sprintf(", \"extra_%d\": \"value_%d\"", rng.Intn(100), rng.Intn(100))
				idx := strings.LastIndex(s, "}")
				if idx > 0 {
					mutated = []byte(s[:idx] + extra + s[idx:])
				} else {
					mutated = []byte(s + extra)
				}
			case 3:
				s := string(vaultJSONBytes)
				tampering := []struct{ from, to string }{
					{`"v": 4`, fmt.Sprintf(`"v": %d`, rng.Intn(10))},
					{`"v": 4`, `"v": "4"`},
					{`"v": 4`, `"v": 4.0`},
					{`"v": 4`, `"v": 04`},
					{`"v": 4`, `"V": 4`},
					{`"v": 4,`, `"v": 5, "x": [true, null, 1e3],`},
					{`"alg": "argon2id"`, `"alg": "argon2i"`},
					{`"alg": "argon2id"`, `"alg": "scrypt"`},
					{`"t": 3`, fmt.Sprintf(`"t": %d`, rng.Intn(12))},
					{`"t": 3`, `"t": 3.0`},
					{`"m_kib": 1048576`, fmt.Sprintf(`"m_kib": %d`, []int{65536, 1048575, 1048577, 4194304, 4194305, rng.Intn(1 << 23)}[rng.Intn(6)])},
					{`"t": 3, "m_kib": 1048576`, `"m_kib": 1048576, "t": 3`},
					{`"p": 1`, fmt.Sprintf(`"p": %d`, rng.Intn(10)+2)},
					{`"wrapped_vk": "`, `"wrapped_vk": "AA==`},
					{`"salt": "`, `"salt": "AA==`},
					{`"salt": `, `"bind": { "kid": "AAAAAAAAAAAAAAAAAAAAAA==" },\n  "salt": `},
					{`"wrapped_vk"`, `"bind": {},\n  "wrapped_vk"`},
					{`"wrapped_vk"`, `"bind": null,\n  "wrapped_vk"`},
					{`"wrapped_vk"`, `"bind": { "kid": "AAAAAAAAAAAAAAAAAAAAAA==" },\n  "wrapped_vk"`},
					{`"wrapped_vk"`, `"inbox_pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",\n  "wrapped_vk"`},
					{`"salt": "`, `"kdf2": 1, "salt": "`},
				}
				t := tampering[rng.Intn(len(tampering))]
				mutated = []byte(strings.Replace(s, t.from, t.to, 1))
			case 4:
				s := string(vaultJSONBytes)
				mutated = []byte(strings.Replace(s, "salt\": \"", "salt\": \"====", 1))
			case 5:
				mutated = append(bytes.Clone(vaultJSONBytes), bytes.Repeat([]byte(" "), 4097)...)
			case 6:
				mutated = make([]byte, rng.Intn(500)+1)
				rng.Read(mutated)
			}

			runDiff("vault.json", 1, mutated, func() ([]byte, error) {
				cfg, err := core.ParseConfig(mutated)
				if err != nil {
					return nil, err
				}
				return sha256Bytes(cfg.Marshal()), nil
			})
		}

		// 2. FUZZ Metadata raw padded bytes (4,500 cases)
		fmt.Println("Fuzzing Metadata (4,500 cases)...")
		baseMeta := core.Metadata{
			Name:  "fuzz.txt",
			Dir:   "docs/sub",
			MTime: 1729000000000000000,
			MIME:  "text/plain",
			Rev:   1,
			Size:  1234,
		}
		basePadded, _, _ := core.EncodeMetadata(baseMeta)

		for i := 0; i < 4500; i++ {
			var mutated []byte
			mode := rng.Intn(7)
			switch mode {
			case 0:
				mutated = mutateBytes(basePadded, rng)
			case 1:
				mutated = bytes.Clone(basePadded)
				delta := rng.Intn(511) + 1
				if rng.Intn(2) == 0 && len(mutated) > delta {
					mutated = mutated[:len(mutated)-delta]
				} else {
					mutated = append(mutated, bytes.Repeat([]byte{0x20}, delta)...)
				}
			case 2:
				mutated = bytes.Clone(basePadded)
				nonSpace := []byte{0x00, 0x09, 0x0A, 0x0D, 'a', '0'}
				pos := len(mutated) - rng.Intn(50) - 1
				if pos >= 0 && pos < len(mutated) {
					mutated[pos] = nonSpace[rng.Intn(len(nonSpace))]
				}
			case 3:
				mutated = append(bytes.Clone(basePadded), bytes.Repeat([]byte{0x20}, 512)...)
			case 4:
				m := core.Metadata{
					Name:  fmt.Sprintf("file_%d.dat", rng.Intn(100)),
					Dir:   fmt.Sprintf("dir_%d", rng.Intn(10)),
					MTime: rng.Int63(),
					MIME:  "application/octet-stream",
					Rev:   int64(rng.Intn(100) + 1),
					Size:  rng.Int63n(1 << 62),
				}
				if rng.Intn(6) == 0 {
					m.Size = []int64{-1, 1<<60 + 1, 0, 4096, 4097}[rng.Intn(5)]
				}
				if rng.Intn(4) == 0 {
					m.Rev = int64(rng.Intn(5) - 3)
				}
				if rng.Intn(4) == 0 {
					m.Name = []string{"", ".", "..", "a/b", "a\x00b"}[rng.Intn(5)]
				}
				if rng.Intn(4) == 0 {
					m.Dir = []string{"/a", "a/", "a//b", "a/./b", "a/../b"}[rng.Intn(5)]
				}
				encoded, _, err := core.EncodeMetadata(m)
				if err != nil {
					mutated = []byte(fmt.Sprintf(`{"name":"%s","dir":"%s","mtime":%d,"mime":"","rev":%d,"size":%d}`,
						m.Name, m.Dir, m.MTime, m.Rev, m.Size))
					padLen := 512 - (len(mutated) % 512)
					if padLen < 512 {
						mutated = append(mutated, bytes.Repeat([]byte{0x20}, padLen)...)
					}
				} else {
					mutated = encoded
				}
			case 5:
				escapes := []string{`\u0000`, `\u001f`, `\u0020`, `\u0041`, `\n`, `\t`, `\r`, `\/`}
				esc := escapes[rng.Intn(len(escapes))]
				rawJSON := fmt.Sprintf(`{"name":"test%s","dir":"","mtime":123,"mime":"","rev":1,"size":0}`, esc)
				padLen := 512 - (len(rawJSON) % 512)
				mutated = append([]byte(rawJSON), bytes.Repeat([]byte{0x20}, padLen)...)
			case 6:
				mutated = make([]byte, rng.Intn(2048))
				rng.Read(mutated)
			}

			runDiff("metadata", 2, mutated, func() ([]byte, error) {
				m, err := core.DecodeMetadata(mutated)
				if err != nil {
					return nil, err
				}
				metaStr := fmt.Sprintf("%s|%s|%d|%s|%d|%d", m.Name, m.Dir, m.MTime, m.MIME, m.Rev, m.Size)
				return sha256Bytes([]byte(metaStr)), nil
			})
		}

		// 3. FUZZ .obj files (6,500 cases)
		fmt.Println("Fuzzing Object files (6,500 cases)...")

		for i := 0; i < 6500; i++ {
			seed := objSeeds[rng.Intn(len(objSeeds))]
			var mutated []byte
			var expectedID core.FileID = seed.id

			mode := rng.Intn(8)
			switch mode {
			case 0: // unmutated valid seed
				mutated = bytes.Clone(seed.data)
			case 1:
				mutated = mutateBytes(seed.data, rng)
			case 2:
				mutated = bytes.Clone(seed.data)
				offset := rng.Intn(min(86, len(mutated)))
				mutated[offset] = byte(rng.Intn(256))
			case 3:
				mutated = bytes.Clone(seed.data)
				if len(mutated) >= 86 {
					badLens := []uint32{0, 28, 512, 539, 541, 65565, 70000, 0xFFFFFFFF}
					bl := badLens[rng.Intn(len(badLens))]
					binary.BigEndian.PutUint32(mutated[82:86], bl)
				}
			case 4:
				mutated = bytes.Clone(seed.data)
				if len(mutated) >= 86 {
					metaLen := int(binary.BigEndian.Uint32(mutated[82:86]))
					hdrLen := 86 + metaLen
					// Includes the first padded sizes (4096 + tag, 4352 + tag) and lengths that are not Padme sizes.
					targetCtTotals := []int{0, 1, 15, 65552 + 1, 65552 + 15, 65552 + 16, 131104 + 16, 4096 + 16, 4352 + 16, 4097 + 16, 5000 + 16}
					target := targetCtTotals[rng.Intn(len(targetCtTotals))]
					newTotal := hdrLen + target
					if newTotal > len(mutated) {
						mutated = append(mutated, make([]byte, newTotal-len(mutated))...)
					} else if newTotal > 0 {
						mutated = mutated[:newTotal]
					}
				}
			case 5:
				mutated = bytes.Clone(seed.data)
				if len(mutated) > 86+540 {
					pos := 86 + 540 + rng.Intn(len(mutated)-(86+540))
					mutated[pos] ^= byte(rng.Intn(255) + 1)
				}
			case 6:
				mutated = bytes.Clone(seed.data)
				expectedID = core.FileID{}
				rng.Read(expectedID[:])
			case 7:
				mutated = bytes.Clone(seed.data)
				cut := rng.Intn(len(mutated))
				mutated = mutated[:cut]
			}

			payload := append(expectedID[:], mutated...)
			runDiff("objects", 3, payload, func() ([]byte, error) {
				var out bytes.Buffer
				meta, err := core.DecryptObject(bytes.NewReader(mutated), int64(len(mutated)), expectedID, vaultKeys, &out)
				if err != nil {
					return nil, err
				}
				metaStr := fmt.Sprintf("%s|%s|%d|%s|%d|%d", meta.Name, meta.Dir, meta.MTime, meta.MIME, meta.Rev, meta.Size)
				res := sha256Bytes(out.Bytes())
				res = append(res, sha256Bytes([]byte(metaStr))...)
				return res, nil
			})
		}

		// 4. FUZZ .inb inbox files & Ingest (4,500 cases)
		fmt.Println("Fuzzing Inbox & Ingest (4,500 cases)...")
		var devices [][16]byte
		for _, d := range state.Devices() {
			devices = append(devices, d.ID)
		}
		for i := 0; i < 4500; i++ {
			var mutated []byte
			var expectedID core.FileID = inboxID

			mode := rng.Intn(9)
			switch mode {
			case 0: // unmutated valid seed
				mutated = bytes.Clone(inboxInbBytes)
			case 8: // the inbox negatives: unknown, revoked, tombstoned and the rest
				n := inboxNegatives[rng.Intn(len(inboxNegatives))]
				mutated, expectedID = bytes.Clone(n.data), n.id
			case 1:
				mutated = mutateBytes(inboxInbBytes, rng)
			case 2:
				mutated = bytes.Clone(inboxInbBytes)
				offset := rng.Intn(min(74, len(mutated)))
				mutated[offset] = byte(rng.Intn(256))
			case 3:
				mutated = bytes.Clone(inboxInbBytes)
				if len(mutated) >= 74 {
					badLens := []uint32{0, 28, 512, 539, 541, 65565, 70000, 0xFFFFFFFF}
					bl := badLens[rng.Intn(len(badLens))]
					binary.BigEndian.PutUint32(mutated[70:74], bl)
				}
			case 4:
				mutated = bytes.Clone(inboxInbBytes)
				if len(mutated) >= 74 {
					switch rng.Intn(4) {
					case 0: // all-zero eph_pub
						for k := 38; k < 70; k++ {
							mutated[k] = 0
						}
					case 1:
						mutated[38+rng.Intn(32)] ^= 0xFF
					case 2: // another known device: authenticates as nothing
						copy(mutated[22:38], devices[rng.Intn(len(devices))][:])
					case 3:
						mutated[22+rng.Intn(16)] ^= 0xFF
					}
				}
			case 5:
				mutated = bytes.Clone(inboxInbBytes)
				if len(mutated) > 74+540 {
					pos := 74 + 540 + rng.Intn(len(mutated)-(74+540))
					mutated[pos] ^= byte(rng.Intn(255) + 1)
				}
			case 6:
				mutated = bytes.Clone(inboxInbBytes)
				expectedID = core.FileID{}
				rng.Read(expectedID[:])
			case 7:
				mutated = bytes.Clone(inboxInbBytes)
				cut := rng.Intn(len(mutated))
				mutated = mutated[:cut]
			}

			payload := append(expectedID[:], mutated...)
			runDiff("inbox-ingest", 4, payload, func() ([]byte, error) {
				var objBuf bytes.Buffer
				info, err := core.IngestInbox(bytes.NewReader(mutated), int64(len(mutated)), expectedID, vaultKeys, state, &objBuf)
				if err != nil {
					return nil, err
				}
				var plainBuf bytes.Buffer
				meta, err := core.DecryptObject(bytes.NewReader(objBuf.Bytes()), int64(objBuf.Len()), info.ObjectID, vaultKeys, &plainBuf)
				if err != nil {
					return nil, err
				}
				metaStr := fmt.Sprintf("%s|%s|%d|%s|%d|%d", meta.Name, meta.Dir, meta.MTime, meta.MIME, meta.Rev, meta.Size)
				res := sha256Bytes(plainBuf.Bytes())
				res = append(res, sha256Bytes([]byte(metaStr))...)
				return res, nil
			})
		}

		// 5. FUZZ Recovery Keys (3,000 cases)
		fmt.Println("Fuzzing Recovery Keys (3,000 cases)...")
		baseRecoveryKey := vecMap.Vault.RecoveryKey
		b32Alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

		for i := 0; i < 3000; i++ {
			var inputStr string
			mode := rng.Intn(6)
			switch mode {
			case 0:
				chars := []byte(baseRecoveryKey)
				var mutatedChars []byte
				for _, c := range chars {
					if c >= 'A' && c <= 'Z' && rng.Intn(2) == 0 {
						c += 32
					}
					if rng.Intn(10) == 0 {
						mutatedChars = append(mutatedChars, ' ')
					}
					if rng.Intn(10) == 0 {
						mutatedChars = append(mutatedChars, '-')
					}
					mutatedChars = append(mutatedChars, c)
				}
				inputStr = string(mutatedChars)
			case 1:
				chars := []byte(baseRecoveryKey)
				pos := rng.Intn(len(chars))
				for chars[pos] == '-' || chars[pos] == ' ' {
					pos = rng.Intn(len(chars))
				}
				orig := chars[pos]
				newChar := b32Alphabet[rng.Intn(len(b32Alphabet))]
				for newChar == orig {
					newChar = b32Alphabet[rng.Intn(len(b32Alphabet))]
				}
				chars[pos] = newChar
				inputStr = string(chars)
			case 2:
				chars := []byte(baseRecoveryKey)
				clean := strings.ReplaceAll(strings.ReplaceAll(string(chars), "-", ""), " ", "")
				cut := rng.Intn(len(clean) + 10)
				if cut <= len(clean) {
					inputStr = clean[:cut]
				} else {
					inputStr = clean + strings.Repeat("A", cut-len(clean))
				}
			case 3:
				invalidChars := []string{"0", "1", "8", "9", "!", "?", "é", "한", "§"}
				inv := invalidChars[rng.Intn(len(invalidChars))]
				s := baseRecoveryKey
				pos := rng.Intn(len(s))
				inputStr = s[:pos] + inv + s[pos:]
			case 4:
				if len(vecMap.RecoveryKeys) > 0 {
					vkSample := vecMap.RecoveryKeys[rng.Intn(len(vecMap.RecoveryKeys))]
					inputStr = vkSample.Input
				} else {
					inputStr = baseRecoveryKey + "X"
				}
			case 5:
				l := rng.Intn(70) + 1
				buf := make([]byte, l)
				for j := 0; j < l; j++ {
					buf[j] = b32Alphabet[rng.Intn(len(b32Alphabet))]
				}
				inputStr = string(buf)
			}

			runDiff("recovery-keys", 6, []byte(inputStr), func() ([]byte, error) {
				vk, err := core.DecodeRecoveryKey(inputStr)
				if err != nil {
					return nil, err
				}
				return vk[:], nil
			})
		}

		// 6. FUZZ Paths (1,000 cases)
		fmt.Println("Fuzzing Paths (1,000 cases)...")
		hexChars := "0123456789abcdef"
		for i := 0; i < 500; i++ {
			var testPath string
			mode := rng.Intn(5)
			id := make([]byte, 32)
			for j := 0; j < 32; j++ {
				id[j] = hexChars[rng.Intn(len(hexChars))]
			}
			idStr := string(id)
			switch mode {
			case 0:
				testPath = fmt.Sprintf("objects/%s/%s.obj", idStr[:2], idStr)
			case 1:
				testPath = fmt.Sprintf("objects/%s/%s.obj", strings.ToUpper(idStr[:2]), strings.ToUpper(idStr))
			case 2:
				testPath = fmt.Sprintf("objects/%s/%s.obj", "ff", idStr)
			case 3:
				testPath = fmt.Sprintf("wrong/%s/%s.obj", idStr[:2], idStr)
			case 4:
				testPath = fmt.Sprintf("objects/%s/%s.inb", idStr[:2], idStr)
			}

			runDiff("object-paths", 7, []byte(testPath), func() ([]byte, error) {
				fid, err := core.ParseObjectPath(testPath)
				if err != nil {
					return nil, err
				}
				return fid[:], nil
			})
		}

		for i := 0; i < 500; i++ {
			var testPath string
			mode := rng.Intn(4)
			id := make([]byte, 32)
			for j := 0; j < 32; j++ {
				id[j] = hexChars[rng.Intn(len(hexChars))]
			}
			idStr := string(id)
			switch mode {
			case 0:
				testPath = fmt.Sprintf("%s.inb", idStr)
			case 1:
				testPath = fmt.Sprintf("%s.inb", strings.ToUpper(idStr))
			case 2:
				testPath = fmt.Sprintf("inbox/%s.inb", idStr)
			case 3:
				testPath = fmt.Sprintf("%s.obj", idStr)
			}

			runDiff("inbox-names", 8, []byte(testPath), func() ([]byte, error) {
				fid, err := core.ParseInboxName(testPath)
				if err != nil {
					return nil, err
				}
				return fid[:], nil
			})
		}

		// 7. FUZZ Ingest Idempotency (1,000 cases)
		fmt.Println("Fuzzing Ingest Idempotency (1,000 cases)...")
		for i := 0; i < 1000; i++ {
			var inbData []byte = bytes.Clone(inboxInbBytes)
			var objData []byte = bytes.Clone(inboxObjBytes)
			mode := rng.Intn(5)
			switch mode {
			case 0:
				// identical matching pair
			case 1:
				if len(objData) > 50 {
					objData[40] ^= 0x01
				}
			case 2:
				if len(objData) > 100 {
					objData[len(objData)-1] ^= 0x01
				}
			case 3:
				if len(inbData) > 80 {
					inbData[74] ^= 0x01
				}
			case 4:
				if len(inbData) > 100 {
					inbData[len(inbData)-1] ^= 0x01
				}
			}

			var payload []byte
			payload = append(payload, inboxID[:]...)
			var inbLenBytes [4]byte
			binary.BigEndian.PutUint32(inbLenBytes[:], uint32(len(inbData)))
			payload = append(payload, inbLenBytes[:]...)
			payload = append(payload, inbData...)
			payload = append(payload, objData...)

			runDiff("idempotency", 9, payload, func() ([]byte, error) {
				err := core.CheckAlreadyIngested(
					bytes.NewReader(inbData), int64(len(inbData)),
					bytes.NewReader(objData), int64(len(objData)),
					inboxID, vaultKeys, state,
				)
				if err == nil {
					return []byte{1}, nil
				}
				if errors.Is(err, core.ErrConflict) {
					return []byte{0}, nil
				}
				return nil, err
			})
		}

		// 8. FUZZ state records (2,000 cases)
		fmt.Println("Fuzzing State records (2,000 cases)...")
		for i := 0; i < 2000; i++ {
			seed := recSeeds[rng.Intn(len(recSeeds))]
			mutated := bytes.Clone(seed.data)
			expectedID := seed.id
			switch rng.Intn(6) {
			case 0: // unmutated
			case 1:
				mutated = mutateBytes(seed.data, rng)
			case 2:
				mutated[rng.Intn(22)] ^= byte(rng.Intn(255) + 1)
			case 3:
				mutated[22+rng.Intn(len(mutated)-22)] ^= byte(rng.Intn(255) + 1)
			case 4:
				rng.Read(expectedID[:])
			case 5: // a record negative
				n := recNegatives[rng.Intn(len(recNegatives))]
				mutated, expectedID = bytes.Clone(n.data), n.id
			}
			payload := append(expectedID[:], mutated...)
			runDiff("state-records", 10, payload, func() ([]byte, error) {
				r, err := core.OpenRecord(mutated, expectedID, vaultKeys)
				if err != nil {
					return nil, err
				}
				return sha256Bytes([]byte(recordSummary(r))), nil
			})
		}

		elapsed := time.Since(start)
		fmt.Println("\n================ FUZZER RESULTS SUMMARY ================")
		fmt.Printf("Total inputs executed: %d in %.2fs (%.1f tests/sec)\n",
			totalTests, elapsed.Seconds(), float64(totalTests)/elapsed.Seconds())
		fmt.Printf("Total mismatches:      %d\n", totalMismatches)
		fmt.Println("---------------------------------------------------------")
		for cat, st := range categoryStats {
			fmt.Printf("  %-16s: %5d tests | Go acc: %5d | Swift acc: %5d | Both acc: %5d\n",
				cat, st.total, st.goAcc, st.swiftAcc, st.bothAcc)
		}
		fmt.Println("=========================================================")

		if totalMismatches == 0 && totalTests >= 25000 {
			fmt.Println("RESULT: ALL DIFFERENTIAL FUZZING CHECKS PASSED PERFECTLY!")
		} else {
			fmt.Printf("RESULT: FAILED with %d mismatches or insufficient tests (%d < 25000)\n", totalMismatches, totalTests)
			os.Exit(1)
		}
	}

	if *cliFlag != "" && *swiftToolFlag != "" {
		runCLISample(*cliFlag, *swiftToolFlag, repoDir, *cliCasesFlag, objSeeds, vaultJSONBytes)
	}
}

func runCLISample(cliBin, swiftToolBin, repoDir string, totalCases int, objSeeds []objSeed, vaultJSON []byte) {
	fmt.Printf("\n=== Running Real-Process CLI Sample (%d cases / %d Argon2id processes) ===\n", totalCases, totalCases*2)
	cliBin, err := filepath.Abs(cliBin)
	if err != nil {
		fmt.Printf("FAIL: cli path %v\n", err)
		os.Exit(1)
	}
	swiftToolBin, err = filepath.Abs(swiftToolBin)
	if err != nil {
		fmt.Printf("FAIL: swift tool path %v\n", err)
		os.Exit(1)
	}

	workers := runtime.NumCPU()
	if workers < 4 {
		workers = 4
	}
	if workers > 16 {
		workers = 16
	}
	casesPerWorker := (totalCases + workers - 1) / workers

	var mismatches atomic.Int64
	var goAccepted atomic.Int64
	var swiftAccepted atomic.Int64
	var bothAccepted atomic.Int64
	var completed atomic.Int64

	var wg sync.WaitGroup
	start := time.Now()
	passphrase := "correct horse battery staple\n"

	for w := 0; w < workers; w++ {
		wID := w
		startIdx := w * casesPerWorker
		endIdx := startIdx + casesPerWorker
		if endIdx > totalCases {
			endIdx = totalCases
		}
		if startIdx >= endIdx {
			continue
		}
		wg.Add(1)
		go func(startCase, endCase int) {
			defer wg.Done()
			tmp, err := os.MkdirTemp("", fmt.Sprintf("ndes-cli-fuzz-%d-*", wID))
			if err != nil {
				fmt.Printf("Worker %d mkdir: %v\n", wID, err)
				mismatches.Add(1)
				return
			}
			defer os.RemoveAll(tmp)

			vaultDir := filepath.Join(tmp, "vault")
			_ = os.MkdirAll(vaultDir, 0700)
			_ = os.WriteFile(filepath.Join(vaultDir, "vault.json"), vaultJSON, 0600)

			wRng := rand.New(rand.NewSource(int64(0x5EED + startCase)))

			for i := startCase; i < endCase; i++ {
				seed := objSeeds[wRng.Intn(len(objSeeds))]
				var mutated []byte

				mode := wRng.Intn(8)
				switch mode {
				case 0:
					mutated = bytes.Clone(seed.data)
				case 1:
					mutated = mutateBytes(seed.data, wRng)
				case 2:
					mutated = bytes.Clone(seed.data)
					offset := wRng.Intn(min(86, len(mutated)))
					mutated[offset] = byte(wRng.Intn(256))
				case 3:
					mutated = bytes.Clone(seed.data)
					if len(mutated) >= 86 {
						badLens := []uint32{0, 28, 512, 539, 541, 65565, 70000, 0xFFFFFFFF}
						bl := badLens[wRng.Intn(len(badLens))]
						binary.BigEndian.PutUint32(mutated[82:86], bl)
					}
				case 4:
					mutated = bytes.Clone(seed.data)
					if len(mutated) >= 86 {
						metaLen := int(binary.BigEndian.Uint32(mutated[82:86]))
						hdrLen := 86 + metaLen
						// Includes the first padded sizes (4096 + tag, 4352 + tag) and lengths that are not Padme sizes.
						targetCtTotals := []int{0, 1, 15, 65552 + 1, 65552 + 15, 65552 + 16, 131104 + 16, 4096 + 16, 4352 + 16, 4097 + 16, 5000 + 16}
						target := targetCtTotals[wRng.Intn(len(targetCtTotals))]
						newTotal := hdrLen + target
						if newTotal > len(mutated) {
							mutated = append(mutated, make([]byte, newTotal-len(mutated))...)
						} else if newTotal > 0 {
							mutated = mutated[:newTotal]
						}
					}
				case 5:
					mutated = bytes.Clone(seed.data)
					if len(mutated) > 86+540 {
						pos := 86 + 540 + wRng.Intn(len(mutated)-(86+540))
						mutated[pos] ^= byte(wRng.Intn(255) + 1)
					}
				case 6:
					mutated = bytes.Clone(seed.data)
					if len(mutated) >= 22 {
						mutated[wRng.Intn(22)] ^= byte(wRng.Intn(255) + 1)
					}
				case 7:
					mutated = bytes.Clone(seed.data)
					cut := wRng.Intn(len(mutated))
					mutated = mutated[:cut]
				}

				idHex := seed.id.String()
				objDir := filepath.Join(vaultDir, "objects", idHex[:2])
				_ = os.MkdirAll(objDir, 0700)
				objPath := filepath.Join(objDir, idHex+".obj")
				_ = os.WriteFile(objPath, mutated, 0600)

				outGo := filepath.Join(tmp, fmt.Sprintf("out_go_%d", i))
				outSwift := filepath.Join(tmp, fmt.Sprintf("out_sw_%d", i))

				// Run Go CLI
				cmdGo := exec.Command(cliBin, "get", idHex, "-o="+outGo, "--vault="+vaultDir, "--passphrase-stdin")
				cmdGo.Stdin = strings.NewReader(passphrase)
				goErr := cmdGo.Run()
				goOk := (goErr == nil)

				// Run Swift tool
				cmdSwift := exec.Command(swiftToolBin, "decrypt-object", filepath.Join(vaultDir, "vault.json"), objPath, outSwift)
				cmdSwift.Stdin = strings.NewReader(passphrase)
				swErr := cmdSwift.Run()
				swOk := (swErr == nil)

				if goOk {
					goAccepted.Add(1)
				}
				if swOk {
					swiftAccepted.Add(1)
				}
				if goOk && swOk {
					bothAccepted.Add(1)
					bGo, _ := os.ReadFile(outGo)
					bSw, _ := os.ReadFile(outSwift)
					if !bytes.Equal(bGo, bSw) {
						mismatches.Add(1)
						fmt.Printf("CLI OUTPUT DIFFERENCE at case %d: Go len=%d, Swift len=%d\n", i, len(bGo), len(bSw))
					}
				} else if goOk != swOk {
					mismatches.Add(1)
					fmt.Printf("CLI MISMATCH at case %d: Go ok=%v (err=%v), Swift ok=%v (err=%v), mutatedLen=%d\n",
						i, goOk, goErr, swOk, swErr, len(mutated))
				}

				_ = os.Remove(objPath)
				_ = os.Remove(outGo)
				_ = os.Remove(outSwift)

				done := completed.Add(1)
				if done%500 == 0 || done == int64(totalCases) {
					fmt.Printf("  Progress: %d/%d cases done (%.1fs)...\n", done, totalCases, time.Since(start).Seconds())
				}
			}
		}(startIdx, endIdx)
	}

	wg.Wait()
	elapsed := time.Since(start)
	fmt.Println("---------------------------------------------------------")
	fmt.Printf("CLI Sample Summary: %d cases in %.2fs (%.1f cases/sec)\n", totalCases, elapsed.Seconds(), float64(totalCases)/elapsed.Seconds())
	fmt.Printf("  Go accepted:    %d\n", goAccepted.Load())
	fmt.Printf("  Swift accepted: %d\n", swiftAccepted.Load())
	fmt.Printf("  Both accepted:  %d\n", bothAccepted.Load())
	fmt.Printf("  CLI mismatches: %d\n", mismatches.Load())
	fmt.Println("=========================================================")
	if mismatches.Load() > 0 {
		fmt.Printf("RESULT: FAILED with %d CLI mismatches\n", mismatches.Load())
		os.Exit(1)
	}
}

// recordSummary is the same text the Swift harness prints for a record.
func recordSummary(r core.Record) string {
	switch r.Type {
	case core.RecordDevice:
		return fmt.Sprintf("device|%s|%s|%d", r.Device, r.Label, r.Created)
	case core.RecordRevoke:
		return fmt.Sprintf("revoke|%s", r.Device)
	default:
		return fmt.Sprintf("tombstone|%s", r.Object)
	}
}

// parseRecordPath returns the record id of "state/<id>.rec".
func parseRecordPath(p string) (core.FileID, error) {
	name, ok := strings.CutPrefix(p, core.StateDir+"/")
	if !ok {
		return core.FileID{}, fmt.Errorf("%w: not a state record path", core.ErrPathMismatch)
	}
	return core.ParseRecordName(name)
}

// errorClass maps a Go core error to the class names of testvectors/README.md,
// as NdesError.vectorClass does in Swift.
func errorClass(err error) string {
	for _, c := range []struct {
		err   error
		class string
	}{
		{core.ErrUnknownDevice, "unknown_device"},
		{core.ErrDeviceRevoked, "revoked_device"},
		{core.ErrTombstoned, "tombstoned"},
		{core.ErrPathMismatch, "path"},
		{core.ErrUnsupported, "unsupported"},
		{core.ErrMetadata, "metadata"},
		{core.ErrAuth, "auth"},
		{core.ErrRecoveryKeyTypo, "recovery_typo"},
		{core.ErrMalformed, "malformed"},
	} {
		if errors.Is(err, c.err) {
			return c.class
		}
	}
	return "other: " + err.Error()
}
