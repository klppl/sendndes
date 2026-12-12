//go:build ndes_testkdf

package main

import "github.com/klppl/sendndes/core"

// Only scripts/test-app.sh builds with this tag: the helper for the Mac app's
// integration tests gives new vaults the cheapest legal Argon2id cost, so each
// test does not spend seconds and 1 GiB per unlock. Release builds never set
// it (scripts/build-app.sh, scripts/release-mac.sh, scripts/build-linux.sh).
func init() { newVaultKDF = core.KDFParams{T: core.KDFMinT, MKiB: core.KDFMinMKiB} }
