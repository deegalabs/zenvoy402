#!/usr/bin/env bash
# DEMO ONLY. Tests run.sh's state-dir handling (preflight, cleanup) and its `absent` secret check
# with a fake docker: no real docker, no network, no root. Every state dir is a throwaway mktemp
# directory. Exit code = number of failures. RUN=<file> tests another copy of run.sh (it must sit
# inside a git checkout, since run.sh reads the repository).
set -u
if [ "$(id -u)" = 0 ]; then echo "run as a non-root user" >&2; exit 2; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
RUN=${RUN:-$HERE/run.sh}
SHA=$(git -C "$(dirname "$RUN")" rev-parse HEAD)
F=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; F=$((F+1)); }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# Fake docker. FAKE_MODE: ok (objects in $FAKE_DB, removals delete them), fail (every call exits
# 126), busy (lists objects, refuses every removal), stuck (removal exits 0 but nothing goes).
FAKE="$W/docker"
cat > "$FAKE" <<'EOF'
#!/usr/bin/env bash
mode=${FAKE_MODE:-ok}; db=${FAKE_DB:?}
[ "$mode" = fail ] && { echo "fake docker: cannot connect" >&2; exit 126; }
list() { awk -v k="$1" '$1 == k {print $2}' "$db"; }
del() {
  if [ "$mode" = busy ]; then echo "Error: $2 is in use" >&2; exit 1; fi
  [ "$mode" = stuck ] && return 0
  awk -v k="$1" -v n="$2" '!($1 == k && $2 == n)' "$db" > "$db.new" && mv "$db.new" "$db"
}
case "$1 ${2:-}" in
  "version "*) echo "client fake server fake (linux/amd64)" ;;
  "ps "*) list container ;;
  "network ls") list network ;;
  "volume ls") list volume ;;
  "images "*) list image ;;
  "rm "*) del container "$3" ;;
  "network rm") del network "$3" ;;
  "volume rm") del volume "$3" ;;
  "rmi "*) del image "$2" ;;
  *) echo "fake docker: unexpected call: $*" >&2; exit 99 ;;
esac
EOF
chmod 0755 "$FAKE"

seed_db() { # seed_db <file>: three gate2 objects and one foreign volume
  printf '%s\n' "container gate2-zenvoyd" "network gate2-int" "volume gate2-zenvoy-data" \
    "volume gate2-merchant" "volume other-vol" "image gate2-zenvoyd:abc" > "$1"
}

run() { # run <state dir> <mode> <stage>: output in $W/out, exit code in $RC
  local st=$1 mode=$2; shift 2
  GATE2_STATE=$st DOCKER=$FAKE FAKE_MODE=$mode FAKE_DB=$DB ZENVOYD_SHA=$SHA TOOLS_SHA=$SHA \
    bash "$RUN" "$@" > "$W/out" 2>&1
  RC=$?
}
gone() { [ ! -e "$1" ]; }
kept() { [ -s "$1/passphrase" ]; }
nonzero() { [ "$RC" != 0 ]; }
said() { grep -qF "$1" "$W/out"; }

# B1: fresh state dir, preflight then cleanup, objects removable: everything gate2-* goes.
DB=$W/db1; seed_db "$DB"; S1=$(mktemp -d "$W/s.XXXX")
run "$S1" ok preflight; check "B1 preflight on an empty dir succeeds" [ "$RC" = 0 ]
run "$S1" ok cleanup
check "B1 cleanup exits 0" [ "$RC" = 0 ]
check "B1 state dir removed" gone "$S1"
check "B1 no gate2-* object left" bash -c "! grep -q ' gate2-' '$DB'"
check "B1 foreign volume untouched" grep -qx 'volume other-vol' "$DB"

# B2: GATE2_KEEP_STATE=1 keeps the state dir.
DB=$W/db2; seed_db "$DB"; S2=$(mktemp -d "$W/s.XXXX")
run "$S2" ok preflight
GATE2_KEEP_STATE=1 run "$S2" ok cleanup
check "B2 cleanup exits 0" [ "$RC" = 0 ]
check "B2 state dir kept" kept "$S2"

# B3: cleanup on a non-empty dir no stage ever used: refused, nothing deleted.
DB=$W/db3; seed_db "$DB"; S3=$(mktemp -d "$W/s.XXXX"); echo mine > "$S3/foreign.txt"
run "$S3" ok cleanup
check "B3 cleanup refuses a foreign dir (non-zero exit)" nonzero
check "B3 foreign file preserved" [ -s "$S3/foreign.txt" ]

# B4: preflight on a non-empty foreign dir: refused before anything is planted.
DB=$W/db4; seed_db "$DB"; S4=$(mktemp -d "$W/s.XXXX")
echo mine > "$S4/foreign.txt"; mkdir "$S4/my-notes"; echo a > "$S4/my-notes/a.txt"
run "$S4" ok preflight
check "B4 preflight refuses a non-empty dir (non-zero exit)" nonzero
check "B4 no passphrase planted" [ ! -e "$S4/passphrase" ]
run "$S4" ok cleanup
check "B4 foreign files preserved after cleanup" test -s "$S4/foreign.txt" -a -s "$S4/my-notes/a.txt"

# B5: docker does not answer during cleanup: fail, keep the state dir (it holds the passphrase).
DB=$W/db5; seed_db "$DB"; S5=$(mktemp -d "$W/s.XXXX")
run "$S5" ok preflight
run "$S5" fail cleanup
check "B5 cleanup fails (non-zero exit)" nonzero
check "B5 state dir kept with the passphrase" kept "$S5"
check "B5 message says the state dir was kept" said "kept"

# B6: docker lists gate2-* objects and refuses to remove them.
DB=$W/db6; seed_db "$DB"; S6=$(mktemp -d "$W/s.XXXX")
run "$S6" ok preflight
run "$S6" busy cleanup
check "B6 cleanup fails (non-zero exit)" nonzero
check "B6 state dir kept with the passphrase" kept "$S6"

# B8: removals report success but the objects are still listed afterwards.
DB=$W/db8; seed_db "$DB"; S8=$(mktemp -d "$W/s.XXXX")
run "$S8" ok preflight
run "$S8" stuck cleanup
check "B8 cleanup fails when gate2-* objects remain" nonzero
check "B8 state dir kept with the passphrase" kept "$S8"

# B7: GATE2_STATE is a symlink: the real directory is the one used and removed.
DB=$W/db7; seed_db "$DB"; R7=$(mktemp -d "$W/s.XXXX"); ln -s "$R7" "$W/link7"
run "$W/link7" ok preflight
run "$W/link7" ok cleanup
check "B7 cleanup exits 0" [ "$RC" = 0 ]
check "B7 real state dir removed (no passphrase left behind)" gone "$R7"

# B9: GATE2_STATE=. in a non-empty working directory: refused, nothing deleted.
DB=$W/db9; seed_db "$DB"; S9=$(mktemp -d "$W/s.XXXX"); echo mine > "$S9/foreign.txt"
(cd "$S9" && run . ok preflight && echo "$RC" > "$W/rc9")
check "B9 GATE2_STATE=. in a non-empty dir is refused" [ "$(cat "$W/rc9")" != 0 ]
(cd "$S9" && run . ok cleanup)
check "B9 foreign file preserved" [ -s "$S9/foreign.txt" ]

# absent: load die, pass and absent from run.sh and drive them directly.
FUNCS=$(sed -n -e '/^die() /p' -e '/^pass() /p' -e '/^absent() {/,/^}/p' "$RUN")
absent_rc() { # absent_rc <secret file> <text>: exit code of absent, output in $W/out
  bash -c "$FUNCS"'
absent label "$1" "$2"' _ "$1" "$2" > "$W/out" 2>&1
}
printf 'gate2 throwaway s3cr3t\n' > "$W/secret"
absent_rc "$W/secret" ""; check "absent: empty text is not a PASS" [ "$?" != 0 ]
check "absent: empty text says nothing was checked" said "nothing checked"
absent_rc "$W/secret" "clean output"; check "absent: clean text passes" [ "$?" = 0 ]
absent_rc "$W/secret" "x gate2 throwaway s3cr3t y"; check "absent: secret in text fails" [ "$?" != 0 ]
absent_rc "$W/missing" "clean output"; check "absent: missing secret file fails" [ "$?" != 0 ]

echo "$F failure(s)"
exit "$F"
