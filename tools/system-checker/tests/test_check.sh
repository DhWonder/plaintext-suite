#!/bin/sh
# Tests for the Linux side of system-checker (plain-check). It reads the
# machine it runs on, so these check that it builds, runs, answers each
# option, and refuses what it does not understand. Build it first: make

HERE=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$HERE/plain-check"
if [ ! -x "$TOOL" ]; then
    echo "Build it first: make"
    exit 2
fi

failures=0
check() {
    if [ "$2" = "1" ]; then
        printf '  %-64s ok\n' "$1"
    else
        printf '  %-64s FAILED\n' "$1"
        failures=$((failures + 1))
    fi
}
has() { printf '%s' "$1" | grep -q -- "$2" && echo 1 || echo 0; }

echo "Options"
out=$("$TOOL" --help); rc=$?
check "--help exits 0" "$([ $rc -eq 0 ] && echo 1 || echo 0)"
check "and lists --what and --check" "$([ "$(has "$out" -- --what)" = 1 ] && [ "$(has "$out" -- --check)" = 1 ] && echo 1 || echo 0)"
"$TOOL" --bogus >/dev/null 2>&1; rc=$?
check "an unknown option exits 2" "$([ $rc -eq 2 ] && echo 1 || echo 0)"

echo
echo "Inventory (--what)"
out=$("$TOOL" --what); rc=$?
check "--what exits 0" "$([ $rc -eq 0 ] && echo 1 || echo 0)"
check "names the operating system" "$(has "$out" 'Operating system')"
check "names the processor" "$(has "$out" 'Processor')"
check "reports memory" "$(has "$out" 'Memory')"
check "says whether it is real or virtual" "$(has "$out" 'Real or virtual')"
check "does not run the health checks" "$([ "$(has "$out" 'Summary:')" = 0 ] && echo 1 || echo 0)"

echo
echo "Health checks (--check)"
out=$("$TOOL" --check); rc=$?
check "--check exits 0, 1 or 2 (all are a finished run)" "$([ $rc -le 2 ] && echo 1 || echo 0)"
check "looks at disk space" "$(has "$out" 'Disk space')"
check "looks at listening ports" "$(has "$out" 'listening')"
check "ends with a summary" "$(has "$out" 'Summary:')"

echo
echo "Both halves"
out=$("$TOOL"); rc=$?
check "no option runs both and exits 0, 1 or 2" "$([ $rc -le 2 ] && echo 1 || echo 0)"
check "includes the inventory" "$(has "$out" 'Operating system')"
check "includes the summary" "$(has "$out" 'Summary:')"

echo
echo "Wrappers"
sh -n "$HERE/system-check.sh" && r=1 || r=0
check "system-check.sh parses" "$r"
sh -n "$HERE/plain-check-notify.sh" && r=1 || r=0
check "plain-check-notify.sh parses" "$r"

echo
if [ $failures -eq 0 ]; then
    echo "All system-checker checks passed."
    exit 0
fi
echo "$failures checks failed."
exit 1
