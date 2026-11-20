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

# ZV-B7-10: fail closed on any sudo answer that is not the explicit "not allowed"
L2="${LIB:-$HERE/lib-isolation-checks.sh}"
printf '#!/bin/sh\necho "O usuario agent pode executar os seguintes comandos em host:"\n' > "$T/bin/sudo"; chmod +x "$T/bin/sudo"
expect_fail "a translated sudo rule listing is refused" env PATH="$T/bin:$PATH" bash -c ". '$L2'; agent_sudo_rules nobody"
printf '#!/bin/sh\necho "sudo: parse error in /etc/sudoers.d/x"\n' > "$T/bin/sudo"
expect_fail "an unexpected sudo answer is refused" env PATH="$T/bin:$PATH" bash -c ". '$L2'; agent_sudo_rules nobody"
printf '#!/bin/sh\necho "$LC_ALL" > "%s/locale"; echo "User agent is not allowed to run sudo on host."\n' "$T" > "$T/bin/sudo"
expect_ok "the explicit not-allowed answer passes" env PATH="$T/bin:$PATH" LC_ALL=pt_BR.UTF-8 bash -c ". '$L2'; agent_sudo_rules nobody"
[ "$(cat "$T/locale" 2>/dev/null)" = C ] && ok "sudo is asked in the C locale" || bad "sudo locale"
rm "$T/bin/sudo"

# ZV-B7-11: journal probe tests file readability, not directory listing
mkdir -p "$T/j/abc"; chmod 2755 "$T/j" "$T/j/abc"
echo x > "$T/j/abc/system.journal"; chmod 000 "$T/j/abc/system.journal"
expect_ok "listable journal directory with unreadable files passes" sh -c "$(journal_probe_script)" sh "$T/j"
chmod 644 "$T/j/abc/system.journal"
expect_fail "a readable journal file is refused" sh -c "$(journal_probe_script)" sh "$T/j"
expect_ok "absent journal directories pass" sh -c "$(journal_probe_script)" sh "$T/none"

# ZV-B7-13: an operator uid with no account name is NOT CHECKED
expect_rc "operator uid without a name is NOT CHECKED (2)" 2 check_not_operator nobody 4242424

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

# Shared vectors with `zenvoyd doctor` (crates/zenvoyd/tests/fixtures/isolation/, ADR-0028).
# While both implementations are live, the shell side is checked against the same files.
VEC="${VEC:-$HERE/../crates/zenvoyd/tests/fixtures/isolation}"
want="$(grep -v -e '^#' -e '^$' "$VEC/groups.txt" | sort | tr '\n' ' ')"
have="$(printf '%s\n' $ISOLATION_BAD_GROUPS | sort | tr '\n' ' ')"
[ "$want" = "$have" ] && ok "ISOLATION_BAD_GROUPS equals groups.txt" || bad "ISOLATION_BAD_GROUPS differs from groups.txt ($have vs $want)"

want="$(grep -v -e '^#' -e '^$' "$VEC/wsl/markers.txt" | sort | tr '\n' ' ')"
have="$(declare -f is_wsl | sed -n "s/.*grep -qiE '\([^']*\)'.*/\1/p" | tr '|' '\n' | sort | tr '\n' ' ')"
[ "$want" = "$have" ] && ok "is_wsl markers equal wsl/markers.txt" || bad "is_wsl markers differ from wsl/markers.txt ($have vs $want)"
while IFS= read -r line; do
  case "$line" in ''|\#*) continue;; esac
  sample="${line%%$'\t'*}"; exp="${line#*$'\t'}"
  printf '%s\n' "$sample" > "$T/osrelease"
  got="$(grep() { local a=() x; for x in "$@"; do [ "$x" = /proc/sys/kernel/osrelease ] && x="$T/osrelease"; a+=("$x"); done; command grep "${a[@]}"; }
         if is_wsl; then echo wsl; else echo native; fi)"
  [ "$got" = "$exp" ] && ok "wsl vector '$sample' is $exp" || bad "wsl vector '$sample': got $got, want $exp"
done < "$VEC/wsl/osrelease.tsv"

while IFS= read -r line; do
  case "$line" in ''|\#*) continue;; esac
  raw="${line%%$'\t'*}"; exp="${line#*$'\t'}"
  printf '%b' "$raw" > "$T/lu"
  got="$(LOGINUID_FILE="$T/lu" SUDO_UID= PKEXEC_UID= DOAS_USER= operator_uid)"
  [ -n "$got" ] || got=unset
  [ "$got" = "$exp" ] && ok "loginuid vector '$raw' gives $exp" || bad "loginuid vector '$raw': got $got, want $exp"
done < "$VEC/loginuid/manifest.tsv"

# paths.tsv, shell column: real files and links under a temp root, with owner and mode taken
# from the vector through a stat stand-in (a non-root test cannot create root-owned files).
# Paths outside the temp root (its ancestors) count as root-owned 0755, like the vector's root.
declare -A META
while IFS=$'\t' read -r name entries path shell_exp _doctor_exp; do
  case "$name" in ''|\#*) continue;; esac
  R="$(mktemp -d "$T/p.XXXXXX")"; R="$(cd "$R" && pwd -P)"
  META=()
  IFS=';' read -ra ents <<<"$entries"
  for e in "${ents[@]}"; do
    IFS=':' read -r rel typ uid mode target <<<"$e"
    case "$typ" in
      d) mkdir -p "$R/$rel" ;;
      f) mkdir -p "$(dirname "$R/$rel")"; : > "$R/$rel" ;;
      l) mkdir -p "$(dirname "$R/$rel")"
         case "$target" in @*) ln -s "$R/${target#@}" "$R/$rel" ;; *) ln -s "$target" "$R/$rel" ;; esac ;;
    esac
    META["$R/$rel"]="$uid $mode"
  done
  got="$(stat() {
           local fmt="$2" p="$4" m
           case "$p" in "$R"/*) m="${META[$p]:-}" ;; *) m="0 755" ;; esac
           [ -n "$m" ] || { command stat -c "$fmt" -- "$p"; return; }
           if [ "$fmt" = %u ]; then echo "${m% *}"; else echo "${m#* }"; fi
         }
         if check_trusted_path "$R/$path" >/dev/null 2>&1; then echo ok; else echo refuse; fi)"
  [ "$got" = "$shell_exp" ] && ok "paths.tsv $name: shell rule gives $shell_exp" || bad "paths.tsv $name: shell rule gave $got, want $shell_exp"
done < "$VEC/paths.tsv"

if [ "$F" -eq 0 ]; then echo "ALL OK"; else echo "$F FAILED"; fi
exit "$F"
