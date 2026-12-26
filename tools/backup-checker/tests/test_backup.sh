#!/bin/sh
# Tests for backup-witness.sh. Uses a throwaway HOME and folders under a
# temporary directory, so nothing on the real machine is read or changed.

HERE=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$HERE/backup-witness.sh"
WORK=$(mktemp -d "/tmp/backup-witness-test.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT INT TERM
HOME="$WORK/home"
export HOME
mkdir -p "$HOME"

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

echo "A healthy backup"
mkdir -p "$WORK/good"
echo "one" > "$WORK/good/a.txt"
echo "two" > "$WORK/good/b.txt"
out=$(sh "$TOOL" check "$WORK/good"); rc=$?
check "a fresh, non-empty backup exits 0" "$([ $rc -eq 0 ] && echo 1 || echo 0)"
check "and says it looks alive" "$(has "$out" 'looks alive')"
check "and counts the files" "$(has "$out" 'Files found:            2')"
out=$(sh "$TOOL" check "$WORK/good")
check "the second run compares with the first" "$(has "$out" 'Size vs last check:     OK')"

echo
echo "Paths that name the same folder"
mkdir -p "$WORK/a_b" "$WORK/a/b"
echo x > "$WORK/a_b/f"
echo x > "$WORK/a/b/f"
sh "$TOOL" check "$WORK/a_b" >/dev/null
out=$(sh "$TOOL" check "$WORK/a/b")
check "/a_b and /a/b keep separate size records" "$(has "$out" 'first run')"

echo
echo "A backup that shrank"
mkdir -p "$WORK/shrunk"
i=0
while [ $i -lt 40 ]; do
    dd if=/dev/zero of="$WORK/shrunk/f$i" bs=1024 count=64 2>/dev/null
    i=$((i + 1))
done
sh "$TOOL" check "$WORK/shrunk" >/dev/null
i=0
while [ $i -lt 30 ]; do
    rm -f "$WORK/shrunk/f$i"
    i=$((i + 1))
done
out=$(sh "$TOOL" check "$WORK/shrunk"); rc=$?
check "a big drop in size is a warning" "$(has "$out" 'shrank by')"
check "and exits 1" "$([ $rc -eq 1 ] && echo 1 || echo 0)"

echo
echo "Backups that are not there"
mkdir -p "$WORK/empty"
out=$(sh "$TOOL" check "$WORK/empty" 2>&1); rc=$?
check "an empty folder is reported" "$(has "$out" 'empty')"
check "and does not exit 0" "$([ $rc -ne 0 ] && echo 1 || echo 0)"
out=$(sh "$TOOL" check "$WORK/missing" 2>&1); rc=$?
check "a missing folder does not exit 0" "$([ $rc -ne 0 ] && echo 1 || echo 0)"

echo
echo "Old backups"
mkdir -p "$WORK/stale"
echo old > "$WORK/stale/old.txt"
touch -d '10 days ago' "$WORK/stale/old.txt"
out=$(sh "$TOOL" check "$WORK/stale"); rc=$?
check "nothing new for days is a warning" "$(has "$out" 'nothing new in the last')"
check "and exits 1" "$([ $rc -eq 1 ] && echo 1 || echo 0)"

echo
echo "Restore drill"
mkdir -p "$WORK/orig/sub" "$WORK/bk/sub"
echo same > "$WORK/orig/sub/doc.txt"
echo same > "$WORK/bk/sub/doc.txt"
out=$(sh "$TOOL" drill "$WORK/bk" "$WORK/orig"); rc=$?
check "an identical copy matches" "$([ $rc -eq 0 ] && echo 1 || echo 0)"
check "and says MATCH" "$(has "$out" 'MATCH')"
out=$(sh "$TOOL" drill "$WORK/bk/" "$WORK/orig/"); rc=$?
check "trailing slashes do not break the drill" "$([ $rc -eq 0 ] && echo 1 || echo 0)"
echo changed > "$WORK/bk/sub/doc.txt"
out=$(sh "$TOOL" drill "$WORK/bk" "$WORK/orig"); rc=$?
check "a changed copy is a mismatch" "$(has "$out" 'MISMATCH')"
check "and exits 1" "$([ $rc -eq 1 ] && echo 1 || echo 0)"

echo
echo "Arguments"
sh "$TOOL" >/dev/null 2>&1; rc=$?
check "no arguments prints usage and fails" "$([ $rc -ne 0 ] && echo 1 || echo 0)"
sh "$TOOL" check "$WORK/good" --nonsense >/dev/null 2>&1; rc=$?
check "an unknown option is refused" "$([ $rc -ne 0 ] && echo 1 || echo 0)"

echo
if [ $failures -eq 0 ]; then
    echo "All backup-witness checks passed."
    exit 0
fi
echo "$failures checks failed."
exit 1
