#!/bin/sh
# Runs the AppCore tests (a few minutes): builds the real `ndes` helper and a loopback `ndesd`
# into build/test-bin, then `swift test`. Usage: scripts/test-app.sh [swift test args]
set -eu
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local CGO_ENABLED=0
mkdir -p build/test-bin
# ndes_testkdf: new vaults get the cheapest legal KDF cost (cmd/ndes/testkdf.go), never in a release.
go build -trimpath -tags ndes_testkdf -o build/test-bin/ndes ./cmd/ndes
go build -trimpath -o build/test-bin/ndesd ./cmd/ndesd
cd app
NDES_TEST_BIN="$(cd ../build/test-bin && pwd)" swift test --scratch-path "${TMPDIR:-/tmp}/sendndes-test-app" -Xswiftc -DNDES_TESTVECTORS "$@"
