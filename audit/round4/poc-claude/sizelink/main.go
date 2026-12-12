// Throwaway PoC (round 4, Claude): an ingested object's ciphertext length is
// the inbox upload's, minus a constant, so A (object sizes) + D (upload
// sizes) can match an object to its upload by exact length. Run from the repo
// root: go run ./audit/round4/poc-claude/sizelink
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/klppl/sendndes/core"
)

func main() {
	var vk [32]byte
	rand.Read(vk[:])
	keys, err := core.DeriveVaultKeys(vk)
	if err != nil {
		panic(err)
	}
	dev := core.NewDeviceID()
	var st core.State
	st.Add(core.FileID{1}, core.Record{Type: core.RecordDevice, Device: dev, Label: "phone", Created: time.Now().UnixNano()})
	kAuth := keys.SenderKey(dev)
	fmt.Println("plain_size  inbox_bytes  object_bytes  diff")
	for _, n := range []int{1, 5000, 100_000, 1_234_567, 3_000_001} {
		content := make([]byte, n)
		var inb bytes.Buffer
		id, err := core.SealInbox(&inb, keys.InboxPub, dev, kAuth,
			core.Metadata{Name: "IMG_0001.HEIC", Dir: "Camera", MTime: 1, MIME: "image/heic", Size: int64(n)}, bytes.NewReader(content))
		if err != nil {
			panic(err)
		}
		var obj bytes.Buffer
		if _, err := core.IngestInbox(bytes.NewReader(inb.Bytes()), int64(inb.Len()), id, keys, &st, &obj); err != nil {
			panic(err)
		}
		fmt.Printf("%10d  %11d  %12d  %4d\n", n, inb.Len(), obj.Len(), inb.Len()-obj.Len())
	}
}
