//go:build ndes_testkdf

package core

// Only scripts/test-app.sh builds with this tag: the helper for the Mac app's
// integration tests accepts and writes vault.json files at the test floor
// (SPEC 4.2). The release scripts refuse a binary built with it.
func init() { kdfFloorMKiB = KDFTestMinMKiB }
