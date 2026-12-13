#!/bin/bash
# send n*des for iPhone: test, or build and install on your own iPhone.
#
#   scripts/build-ios.sh            same as `test`
#   scripts/build-ios.sh test       tests and unsigned builds; needs Go and Xcode, signs nothing
#   scripts/build-ios.sh install    builds, signs with your team and installs on a connected iPhone; needs Xcode, not Go
#
# test:
#   1. builds ndes (test KDF cost) and ndesd into build/test-bin and runs the SenderCore tests on macOS (`swift test`),
#      including the tests that pair with `ndes device add` and the server's approval flow, seal on the "phone" as
#      that device, upload to a real ndesd on loopback and read the files back with ndes;
#   2. builds the app and the share extension entry points for the generic iOS Simulator and the generic iOS device
#      with CODE_SIGNING_ALLOWED=NO (Swift package targets: no XcodeGen needed);
#   3. if XcodeGen is installed, also generates the Xcode project and builds it unsigned.
#
# install:
#   checks Xcode and XcodeGen (offers `brew install xcodegen`), finds your signing team (TEAM=ABCDE12345 to choose),
#   writes ios/Local.xcconfig if it does not exist, generates the project, builds for the connected iPhone
#   (DEVICE=<udid or name> to choose) with -allowProvisioningUpdates and installs it with devicectl.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
DD="$ROOT/build/ios-derived"
LOGS="$ROOT/build/ios-logs"
mkdir -p "$LOGS"

usage() {
	sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

die() { # message, then the fix
	echo >&2
	echo "error: $1" >&2
	[ $# -gt 1 ] && echo "fix:   $2" >&2
	exit 1
}

is_tty() { [ -t 0 ] && [ -t 2 ]; }   # prompts go to stderr, so they work inside $(...)

# run <log> <cmd...>: runs a command into a log file; prints errors and the result line, and the log tail on failure.
run_logged() {
	local log=$1; shift
	if "$@" >"$log" 2>&1; then
		grep -E "error:|warning:|BUILD SUCCEEDED" "$log" | sort -u || true
	else
		local rc=$?
		grep -E "error:" "$log" | sort -u >&2 || true
		echo "---- last lines of $log" >&2
		tail -n 30 "$log" >&2
		return $rc
	fi
}

need_xcode() {
	xcodebuild -version >/dev/null 2>&1 ||
		die "Xcode is not installed or not selected (xcode-select points to $(xcode-select -p 2>/dev/null || echo nothing))." \
			"install Xcode from the App Store, open it once, then: sudo xcode-select -s /Applications/Xcode.app"
}

# ---------------------------------------------------------------------------------------------------------- test
cmd_test() {
	command -v go >/dev/null 2>&1 || die "Go is needed for the tests (they run a real ndesd)." "brew install go   (or: scripts/build-ios.sh install, which needs no Go)"
	need_xcode
	export GOTOOLCHAIN=local CGO_ENABLED=0
	mkdir -p build/test-bin
	# ndes_testkdf: the test vaults use the cheapest Argon2id cost the test floor allows (64 MiB), not 1 GiB per
	# unlock. This ndes is only for the tests; release builds never set the tag.
	go build -trimpath -tags ndes_testkdf -o build/test-bin/ndes ./cmd/ndes
	go build -trimpath -o build/test-bin/ndesd ./cmd/ndesd

	echo "== SenderCore tests (macOS)"
	if (cd ios && NDES_TEST_BIN="$ROOT/build/test-bin" swift test) >"$LOGS/swift-test.log" 2>&1; then
		tail -n 4 "$LOGS/swift-test.log"
	else
		tail -n 40 "$LOGS/swift-test.log" >&2
		die "swift test failed (full log: $LOGS/swift-test.log)"
	fi

	xb() { # scheme destination
		echo "== $1 for $2"
		(cd ios && run_logged "$LOGS/$1-$(echo "$2" | tr -c 'A-Za-z0-9' _).log" \
			xcodebuild -scheme "$1" -destination "$2" -derivedDataPath "$DD" CODE_SIGNING_ALLOWED=NO build)
	}
	for scheme in SendndesApp ShareExtensionEntry; do
		xb "$scheme" "generic/platform=iOS Simulator"
		xb "$scheme" "generic/platform=iOS"
	done

	if command -v xcodegen >/dev/null 2>&1; then
		echo "== XcodeGen project"
		(cd ios && xcodegen --quiet && run_logged "$LOGS/xcodegen-project.log" \
			xcodebuild -project SendndesIOS.xcodeproj -scheme Sendndes -destination "generic/platform=iOS Simulator" \
			-derivedDataPath "$DD" CODE_SIGNING_ALLOWED=NO build)
	else
		echo "== XcodeGen project skipped (brew install xcodegen)"
	fi
}

# ------------------------------------------------------------------------------------------------------- install
need_xcodegen() {
	command -v xcodegen >/dev/null 2>&1 && return
	command -v brew >/dev/null 2>&1 || die "XcodeGen is not installed." "install Homebrew (https://brew.sh), then: brew install xcodegen"
	if is_tty; then
		printf "XcodeGen is not installed. Install it now with 'brew install xcodegen'? [Y/n] " >&2
		read -r ans
		case "$ans" in "" | y | Y | yes) brew install xcodegen ;; *) die "XcodeGen is needed to make the Xcode project." "brew install xcodegen" ;; esac
	else
		die "XcodeGen is not installed." "brew install xcodegen"
	fi
}

# Prints "TEAMID<TAB>description" lines, one per team found, without duplicates.
find_teams() {
	local tmp
	tmp=$(mktemp -d)
	security find-certificate -a -c "Apple Development" -p 2>/dev/null |
		awk -v d="$tmp" '/BEGIN CERT/{n++} {print > (d "/" n ".pem")}' || true
	local f subj team cn
	for f in "$tmp"/*.pem; do
		[ -f "$f" ] || continue
		openssl x509 -noout -checkend 0 <"$f" >/dev/null 2>&1 || continue   # expired
		subj=$(openssl x509 -noout -subject <"$f" 2>/dev/null) || continue
		team=$(printf '%s\n' "$subj" | sed -n 's/.*OU *= *\([A-Z0-9]\{10\}\).*/\1/p')
		cn=$(printf '%s\n' "$subj" | sed -n 's/.*CN *= *\([^,/]*\).*/\1/p')
		[ -n "$team" ] && printf '%s\t%s\n' "$team" "${cn:-certificate}"
	done
	rm -rf "$tmp"
	# Xcode's signed-in accounts: older Xcode keeps them in IDEProvisioningTeams, newer in
	# IDEProvisioningTeamByIdentifier.
	local key
	for key in IDEProvisioningTeams IDEProvisioningTeamByIdentifier; do
		defaults read com.apple.dt.Xcode "$key" 2>/dev/null |
			sed -n 's/.*teamID = "\{0,1\}\([A-Z0-9]\{10\}\)"\{0,1\};.*/\1/p' |
			while read -r team; do printf '%s\tXcode account\n' "$team"; done
	done
}

pick_team() {
	if [ -n "${TEAM:-}" ]; then echo "$TEAM"; return; fi
	local lines ids n
	lines=$(find_teams | sort -t "$(printf '\t')" -k1,1 -u)
	ids=$(printf '%s\n' "$lines" | cut -f1 | sed '/^$/d')
	n=$(printf '%s\n' "$ids" | sed '/^$/d' | wc -l | tr -d ' ')
	if [ "$n" -eq 0 ]; then
		die "no signing team found (no Apple Development certificate, no account in Xcode)." \
			"open Xcode > Settings > Accounts, add your paid Apple Developer account (a free Personal Team cannot register the App Group), select the team > Manage Certificates > + > Apple Development; then run this again"
	elif [ "$n" -eq 1 ]; then
		echo "$ids"
	elif is_tty; then
		echo "Several signing teams found:" >&2
		printf '%s\n' "$lines" | awk -F '\t' '{printf "  %d) %s  %s\n", NR, $1, $2}' >&2
		printf "Which one? [1-%s] " "$n" >&2
		local choice
		read -r choice
		case "$choice" in '' | *[!0-9]*) die "not a number: $choice" "TEAM=ABCDE12345 scripts/build-ios.sh install" ;; esac
		[ "$choice" -ge 1 ] && [ "$choice" -le "$n" ] || die "no team $choice" "TEAM=ABCDE12345 scripts/build-ios.sh install"
		printf '%s\n' "$ids" | sed -n "${choice}p"
	else
		die "several signing teams found: $(echo $ids)" "TEAM=<one of them> scripts/build-ios.sh install"
	fi
}

write_local_xcconfig() {
	local f="ios/Local.xcconfig"
	if [ -f "$f" ]; then
		echo "== Using existing $f"
		[ -n "${TEAM:-}" ] && ! grep -q "DEVELOPMENT_TEAM *= *$TEAM" "$f" &&
			echo "   note: TEAM=$TEAM is ignored because $f exists; edit or delete it to change team." >&2
		grep -q "^ *DEVELOPMENT_TEAM *= *[A-Z0-9]\{10\}" "$f" ||
			die "$f has no DEVELOPMENT_TEAM." "delete $f and run this again, or add: DEVELOPMENT_TEAM = <your team id>"
		return
	fi
	local team prefix
	team=$(pick_team)
	case "$team" in [A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]) ;;
		*) die "\"$team\" does not look like a team id (10 letters and digits)." "TEAM=ABCDE12345 scripts/build-ios.sh install" ;; esac
	if [ "$team" = PGX5N2V7WQ ]; then
		prefix=se.klippel.sendndes
	else
		prefix="local.$(echo "$team" | tr 'A-Z' 'a-z').sendndes"
	fi
	cat >"$f" <<EOF
// Written by scripts/build-ios.sh install. Not committed. See Local.xcconfig.example.
DEVELOPMENT_TEAM = $team
APP_ID_PREFIX = $prefix
CODE_SIGN_STYLE = Automatic
EOF
	echo "== Wrote $f (team $team, ids $prefix.*)"
}

# Sets DEV_ID and DEV_NAME to the iPhone to install on.
pick_device() {
	local json="$LOGS/devices.json" count i plat udid name pair dev tunnel transport
	xcrun devicectl list devices --json-output "$json" >/dev/null 2>&1 ||
		die "devicectl could not list devices (it needs Xcode 15 or newer)." "update Xcode, open it once to finish installing components, then run this again"
	count=$(plutil -extract result.devices raw -o - "$json" 2>/dev/null || echo 0)
	local ids="" names="" states=""
	i=0
	while [ "$i" -lt "$count" ]; do
		x() { plutil -extract "result.devices.$i.$1" raw -o - "$json" 2>/dev/null || true; }
		plat=$(x hardwareProperties.platform)
		# Simulators are listed too (reality "simulated"); only a real phone can take the install.
		if [ "$plat" = iOS ] && [ "$(x hardwareProperties.reality)" != simulated ]; then
			udid=$(x hardwareProperties.udid)
			name=$(x deviceProperties.name)
			pair=$(x connectionProperties.pairingState)
			dev=$(x deviceProperties.developerModeStatus)
			tunnel=$(x connectionProperties.tunnelState)
			transport=$(x connectionProperties.transportType)
			if [ -z "${DEVICE:-}" ] || [ "$DEVICE" = "$udid" ] || [ "$DEVICE" = "$name" ]; then
				# Only devices that are reachable now: plugged in, or on the network.
				if [ "$tunnel" != unavailable ] || [ -n "$transport" ]; then
					ids="$ids$udid"$'\n'
					names="$names$name"$'\n'
					states="$states$pair $dev"$'\n'
				fi
			fi
		fi
		i=$((i + 1))
	done
	local n
	n=$(printf '%s' "$ids" | sed '/^$/d' | wc -l | tr -d ' ')
	if [ "$n" -eq 0 ]; then
		if [ -n "${DEVICE:-}" ]; then
			die "no connected iPhone matches DEVICE=$DEVICE." "run 'xcrun devicectl list devices' and use a name or identifier from it"
		fi
		die "no iPhone connected." "plug the iPhone into this Mac with a cable, unlock it, then run this again"
	fi
	local choice=1
	if [ "$n" -gt 1 ]; then
		if is_tty; then
			echo "Several iPhones found:" >&2
			paste <(printf '%s' "$names") <(printf '%s' "$ids") | awk -F '\t' '{printf "  %d) %s  (%s)\n", NR, $1, $2}' >&2
			printf "Which one? [1-%s] " "$n" >&2
			read -r choice
			case "$choice" in '' | *[!0-9]*) die "not a number: $choice" "DEVICE=<name> scripts/build-ios.sh install" ;; esac
			[ "$choice" -ge 1 ] && [ "$choice" -le "$n" ] || die "no device $choice" "DEVICE=<name> scripts/build-ios.sh install"
		else
			die "several iPhones connected: $(printf '%s' "$names" | tr '\n' ',' | sed 's/,$//')" "DEVICE=<name> scripts/build-ios.sh install"
		fi
	fi
	DEV_ID=$(printf '%s' "$ids" | sed -n "${choice}p")
	DEV_NAME=$(printf '%s' "$names" | sed -n "${choice}p")
	local st
	st=$(printf '%s' "$states" | sed -n "${choice}p")
	case "$st" in
	"paired "*) ;;
	*) die "$DEV_NAME does not trust this Mac yet." "unlock the iPhone, tap Trust on 'Trust This Computer?' and enter the passcode (unplug and replug if the prompt does not show)" ;;
	esac
	case "$st" in
	*" disabled") die "Developer Mode is off on $DEV_NAME." "on the iPhone: Settings > Privacy & Security > Developer Mode > on, restart, confirm Turn On after unlocking; then run this again" ;;
	esac
	echo "== iPhone: $DEV_NAME ($DEV_ID)"
}

cmd_install() {
	need_xcode
	need_xcodegen
	write_local_xcconfig
	pick_device

	echo "== Generating the Xcode project"
	(cd ios && xcodegen --quiet)

	local dd="$ROOT/build/ios-device" log="$LOGS/device-build.log"
	echo "== Building and signing for $DEV_NAME (log: $log)"
	if ! (cd ios && xcodebuild -project SendndesIOS.xcodeproj -scheme Sendndes -configuration Release \
		-destination "id=$DEV_ID" -derivedDataPath "$dd" -allowProvisioningUpdates build) >"$log" 2>&1; then
		grep -E "error:" "$log" | sort -u >&2 || true
		if grep -qE "No Accounts|No account for team|not signed in" "$log"; then
			die "Xcode has no Apple account for this team." "open Xcode > Settings > Accounts, add your Apple ID, then run this again"
		elif grep -qE "cannot be registered|Failed Registering" "$log"; then
			die "the app ids could not be registered for your team (someone else owns them)." "set a different APP_ID_PREFIX in ios/Local.xcconfig, e.g. local.yourname.sendndes, then run this again"
		elif grep -qE "Developer Mode" "$log"; then
			die "Developer Mode is off on $DEV_NAME." "on the iPhone: Settings > Privacy & Security > Developer Mode > on, restart; then run this again"
		elif grep -qiE "failed to prepare device|not been prepared|Waiting for .* to be available|device is locked|Unable to find a destination" "$log"; then
			die "Xcode could not use $DEV_NAME." "unlock the iPhone, open Xcode > Window > Devices and Simulators once so it can prepare the phone, then run this again"
		elif grep -qE "No profiles|provisioning profile|Signing for" "$log"; then
			die "signing failed." "open ios/SendndesIOS.xcodeproj in Xcode, check Signing & Capabilities of both targets for the exact problem, then run this again"
		fi
		die "the build failed (full log: $log)."
	fi
	local app="$dd/Build/Products/Release-iphoneos/Sendndes.app"
	[ -d "$app" ] || die "the build said it succeeded but $app is missing (full log: $log)."

	echo "== Installing on $DEV_NAME"
	local ilog="$LOGS/device-install.log"
	if ! xcrun devicectl device install app --device "$DEV_ID" "$app" >"$ilog" 2>&1; then
		cat "$ilog" >&2
		if grep -qiE "developer mode" "$ilog"; then
			die "Developer Mode is off on $DEV_NAME." "on the iPhone: Settings > Privacy & Security > Developer Mode > on, restart; then run this again"
		elif grep -qiE "locked" "$ilog"; then
			die "$DEV_NAME is locked." "unlock the iPhone and run this again"
		elif grep -qiE "trust|pair" "$ilog"; then
			die "$DEV_NAME does not trust this Mac." "unlock the iPhone, tap Trust on 'Trust This Computer?', then run this again"
		fi
		die "installing failed (log: $ilog)."
	fi
	echo
	echo "Installed send n*des on $DEV_NAME."
	echo "If iOS says 'Untrusted Developer' when you open it: Settings > General > VPN & Device Management > your Apple ID > Trust."
	echo "Then pair: on the Mac, Settings > Devices > Show QR code; in the app scan it and approve the code on the Mac."
}

case "${1:-test}" in
test) cmd_test ;;
install) cmd_install ;;
-h | --help | help) usage ;;
*)
	usage >&2
	exit 2
	;;
esac
