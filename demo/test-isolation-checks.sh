#!/usr/bin/env bash
# Runs without root. Tests the pure checks in lib-isolation-checks.sh. Exit code = number of failures.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib-isolation-checks.sh"
F=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; F=$((F+1)); }
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
expect_ok()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

for g in sudo wheel docker lxd disk adm systemd-journal; do
  expect_fail "group $g is refused" bad_groups "agent zenvoy-agents $g"
done
expect_ok "plain groups pass" bad_groups "agent zenvoy-agents"

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
echo x > "$T/zenvoyd"; chmod 0755 "$T/zenvoyd"
expect_fail "binary owned by a non-root account is refused" check_trusted_path "$T/zenvoyd"
chmod 0777 "$T"
expect_fail "world-writable directory is refused" check_trusted_path "$T"
ln -s /bin/true "$T/link"
expect_ok "symlink to a root-owned system binary resolves and passes" check_trusted_path "$T/link"
expect_fail "missing file is refused" check_trusted_path "$T/nope"
expect_fail "uid-0 agent refused" check_agent_account root
expect_fail "agent sharing the operator uid refused" check_agent_account "$(id -un)" "$(id -u)"
expect_fail "unknown account refused" check_agent_account no-such-user-zv
if [ "$F" -eq 0 ]; then echo "ALL OK"; else echo "$F FAILED"; fi
exit "$F"
