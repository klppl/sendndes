package core

import "testing"

// In a binary built by `go test` the m_kib floor is KDFTestMinMKiB, so the
// tests of this module do not spend 1 GiB and seconds per unlock (SPEC 4.2).
// testing.Testing is false in every other binary, so release builds keep the
// 1 GiB floor; tests that check the floor itself restore it.
func init() {
	if testing.Testing() {
		kdfFloorMKiB = KDFTestMinMKiB
	}
}
