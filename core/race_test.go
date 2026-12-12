//go:build race

package core

// raceEnabled: under the race detector a 1 GiB Argon2id takes about 25 s,
// so the vault vectors that run the KDF are checked in the plain run only.
const raceEnabled = true
