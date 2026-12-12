package main

import "github.com/klppl/sendndes/core"

// Format v4 compile fix for these tests only: inbox files name a sender
// device. The server-sealing path (being removed in a parallel change)
// seals as the zero device_id, so the tests seal and ingest as that device.

func testSenderKey(k *core.VaultKeys) [core.KeySize]byte { return k.SenderKey(core.DeviceID{}) }

func testState() *core.State {
	st := &core.State{}
	st.Add(core.FileID{1}, core.Record{Type: core.RecordDevice, Label: "phone"})
	return st
}
