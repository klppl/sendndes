package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/klppl/sendndes/core"
)

// readRecord reads one state record file through the vault handle. A file
// longer than a record is read only far enough to know that.
func readRecord(v *dirHandle, f vaultFile) ([]byte, error) {
	r, _, err := v.openFileRel(f.rel)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, core.RecordFileSize+1))
}

// loadState opens every state record with keys and merges them (SPEC 4.8).
// Records that do not authenticate are returned as problems; they change
// nothing.
func loadState(v *dirHandle, s *scan, keys *core.VaultKeys) (*core.State, []string) {
	st := &core.State{}
	var problems []string
	for _, f := range s.records {
		data, err := readRecord(v, f)
		if err == nil {
			var rec core.Record
			if rec, err = core.OpenRecord(data, f.id, keys); err == nil {
				st.Add(f.id, rec)
				continue
			}
		}
		problems = append(problems, fmtProblem(f.rel, err))
	}
	return st, problems
}

// vaultState scans the vault and loads its state, printing a warning for
// every record that does not open.
func (a *app) vaultState(v *dirHandle, keys *core.VaultKeys) (*scan, *core.State, error) {
	s, err := scanVault(v)
	if err != nil {
		return nil, nil, err
	}
	st, problems := loadState(v, s, keys)
	for _, p := range problems {
		fmt.Fprintf(a.stderr, "warning: %s (ignored)\n", p)
	}
	return s, st, nil
}

// vaultSamples reads what a vault key is checked against (SPEC 4.3, 4.5):
// every state record and the start of every object. A file that cannot be
// read still counts as an unreadable one.
func vaultSamples(v *dirHandle, s *scan) core.RecoverySamples {
	var out core.RecoverySamples
	for _, f := range s.records {
		data, _ := readRecord(v, f)
		out.Records = append(out.Records, core.RecordSample{Data: data, ID: f.id})
	}
	for _, f := range s.objects {
		p, size := readPrefix(v, f.rel, 86)
		out.Objects = append(out.Objects, core.ObjectSample{Prefix: p, Size: size, ID: f.id})
	}
	return out
}

// writeRecord seals rec and writes it as a new file under state/, creating
// the directory if needed. Records are never replaced.
func writeRecord(v *dirHandle, keys *core.VaultKeys, rec core.Record) (core.FileID, error) {
	id, data, err := core.SealRecord(keys, rec)
	if err != nil {
		return id, err
	}
	d, _, err := v.mkdirSub(core.StateDir)
	if err != nil {
		return id, err
	}
	defer d.Close()
	err = writeAt(d, core.RecordName(id), writeOpts{}, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		return id, fmt.Errorf("writing %s: %w", core.RecordPath(id), err)
	}
	return id, nil
}

// findDevice resolves a device by id or label.
func findDevice(st *core.State, arg string) (core.Device, error) {
	if id, err := core.ParseDeviceID(arg); err == nil {
		for _, d := range st.Devices() {
			if d.ID == id {
				return d, nil
			}
		}
		return core.Device{}, fmt.Errorf("no device with id %s", id)
	}
	var found []core.Device
	for _, d := range st.Devices() {
		if d.Label == arg {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return core.Device{}, fmt.Errorf("no device labelled %s", display(arg))
	}
	return core.Device{}, errors.New("several devices have this label; use the id (ndes device list)")
}
