#!/usr/bin/env bash
# Tests the pure checks in lib-isolation-checks.sh. Run as a non-root user (CI does). Exit code =
# number of failures. LIB=<file> tests another copy of the library.
set -u
if [ "$(id -u)" = 0 ]; then echo "run as a non-root user" >&2; exit 2; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
. "${LIB:-$HERE/lib-isolation-checks.sh}"
F=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; F=$((F+1)); }
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
expect_ok()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
expect_rc()   { local d="$1" want="$2"; shift 2; "$@" >/dev/null 2>&1; local rc=$?; if [ "$rc" = "$want" ]; then ok "$d"; else bad "$d (rc=$rc, want $want)"; fi; }

for g in sudo wheel admin docker dockerroot lxd lxc incus incus-admin libvirt disk adm systemd-journal input staff; do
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

# sudo rules per user (fake sudo first in PATH)
mkdir "$T/bin"
printf '#!/bin/sh\necho "User agent may run the following commands on host:"\necho "    (ALL) NOPASSWD: ALL"\n' > "$T/bin/sudo"
chmod +x "$T/bin/sudo"
expect_fail "a sudo rule for the account is refused" env PATH="$T/bin:$PATH" bash -c ". '${LIB:-$HERE/lib-isolation-checks.sh}'; agent_sudo_rules nobody"
printf '#!/bin/sh\necho "User agent is not allowed to run sudo on host."\n' > "$T/bin/sudo"
expect_ok "no sudo rule passes" env PATH="$T/bin:$PATH" bash -c ". '${LIB:-$HERE/lib-isolation-checks.sh}'; agent_sudo_rules nobody"
rm "$T/bin/sudo"
printf 'permit nopass nobody as root\n' > "$T/doas.conf"
expect_fail "a doas rule for the account is refused" env DOAS_CONF="$T/doas.conf" bash -c ". '${LIB:-$HERE/lib-isolation-checks.sh}'; agent_sudo_rules nobody"

# operator identity
printf '1000' > "$T/loginuid"; printf '4294967295' > "$T/unset"
[ "$(LOGINUID_FILE="$T/loginuid" operator_uid)" = 1000 ] && ok "operator uid from login uid" || bad "operator uid from login uid"
[ -z "$(LOGINUID_FILE="$T/unset" SUDO_UID= PKEXEC_UID= DOAS_USER= operator_uid)" ] && ok "unset login uid and no sudo variables: unknown" || bad "unknown operator"
[ "$(LOGINUID_FILE="$T/unset" SUDO_UID=1234 operator_uid)" = 1234 ] && ok "fallback to SUDO_UID" || bad "fallback to SUDO_UID"
expect_rc "unknown operator is NOT CHECKED (2), never ok" 2 check_not_operator nobody ""
expect_rc "agent equal to the operator is refused (1)" 1 check_not_operator "$(id -un)" "$(id -u)"
expect_rc "different known operator passes (0)" 0 check_not_operator nobody "$(id -u)"
# the operator in the agents group is refused: use a group the current user belongs to
G="$(id -gn)"
expect_rc "operator in the agents group is refused" 1 env AGENTS_GROUP="$G" bash -c ". '${LIB:-$HERE/lib-isolation-checks.sh}'; check_not_operator nobody '$(id -u)'"
[ -n "$(AGENTS_GROUP="$G" agents_group_members)" ] && ok "agents group members are listed (primary or supplementary)" || bad "agents group members"

# the file that is hashed and installed is the one that was checked (resolved path)
mkdir "$T/stub"
printf '#!/bin/sh\nfor a; do last="$a"; done\nprintf "%%s\\n" "$@" >> "%s/calls"\n' "$T" > "$T/stub/install"
printf '#!/bin/sh\nprintf "sha %%s\\n" "$*" >> "%s/calls"; echo 0000 -\n' "$T" > "$T/stub/sha256sum"
chmod +x "$T/stub/install" "$T/stub/sha256sum"
PATH="$T/stub:$PATH" install_trusted "$T/link" /dev/null >/dev/null 2>&1
REAL="$(readlink -f /bin/true)"
if grep -q "$T/link" "$T/calls" 2>/dev/null; then bad "unresolved path reached install or sha256sum"
elif [ "$(grep -c -- "$REAL" "$T/calls")" -ge 2 ]; then ok "hash and install both use the resolved, checked file"
else bad "resolved path not used"; fi

if [ "$F" -eq 0 ]; then echo "ALL OK"; else echo "$F FAILED"; fi
exit "$F"
