package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/klppl/sendndes/core"
)

// rmWarning is printed by every rm (SPEC 6.5).
const rmWarning = "warning: the file is gone from the vault, but a sync provider's trash, version history or backups may keep copies of the encrypted object"

// cmdRm deletes an object (SPEC 6.5): it writes a tombstone record first,
// so a replay of the inbox file the object came from is refused by ingest
// (M3), then removes the object file. A tombstoned object whose file is
// still there (an interrupted rm, or a sync that brought it back) is
// removed again.
func (a *app) cmdRm(args []string) (retErr error) {
	fs := a.flags("rm", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", jsonErrCode(retErr))
		}
	}()
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	id, err := core.ParseFileID(pos[0])
	if err != nil {
		return fmt.Errorf("rm: takes a file id (see ndes ls): %w", err)
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return err
	}
	xx, name, err := objectsDirFor(v, id)
	if err != nil {
		return err
	}
	defer xx.Close()
	_, lerr := xx.lstat(name)
	present := lerr == nil
	tombstoned := st.Tombstoned(id)
	if !present && !tombstoned {
		return fmt.Errorf("no object with id %s", id)
	}
	if present && !tombstoned {
		// The object should be this vault's; a damaged one may still go.
		if err := checkObjectHeader(xx, name, id, keys); err != nil {
			fmt.Fprintf(a.stderr, "warning: %s does not authenticate (%v); removing it anyway\n", id, err)
		}
	}
	if !tombstoned {
		if _, err := writeRecord(v, keys, core.Record{Type: core.RecordTombstone, Object: id}); err != nil {
			return fmt.Errorf("%w; nothing removed", err)
		}
	}
	if present {
		if err := xx.unlink(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the tombstone is written but %s could not be removed: %w; run ndes rm %s again", core.ObjectPath(id), err, id)
		}
	}
	fmt.Fprintln(a.stderr, rmWarning)
	if *jsonFlag {
		js.rec("removed", "id", id.String(), "tombstone_written", !tombstoned, "object_removed", present)
		return js.rec("end")
	}
	_, err = fmt.Fprintf(a.stdout, "Removed %s.\n", id)
	return err
}

// checkObjectHeader authenticates an object's header and metadata.
func checkObjectHeader(d *dirHandle, name string, id core.FileID, keys *core.VaultKeys) error {
	r, size, err := d.openFile(name)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = core.ReadObjectInfo(r, size, id, keys)
	return err
}
