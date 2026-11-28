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
export SUDOERS_FILES="$T/no-sudoers" DOAS_CONF="$T/no-doas.conf" DOAS_DIR="$T/no-doas.d"  # rule files under test, never the host's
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

# fail closed on any sudo answer that is not the explicit "not allowed"
L2="${LIB:-$HERE/lib-isolation-checks.sh}"
printf '#!/bin/sh\necho "O usuario agent pode executar os seguintes comandos em host:"\n' > "$T/bin/sudo"; chmod +x "$T/bin/sudo"
expect_fail "a translated sudo rule listing is refused" env PATH="$T/bin:$PATH" bash -c ". '$L2'; agent_sudo_rules nobody"
printf '#!/bin/sh\necho "sudo: parse error in /etc/sudoers.d/x"\n' > "$T/bin/sudo"
expect_fail "an unexpected sudo answer is refused" env PATH="$T/bin:$PATH" bash -c ". '$L2'; agent_sudo_rules nobody"
printf '#!/bin/sh\necho "$LC_ALL" > "%s/locale"; echo "User agent is not allowed to run sudo on host."\n' "$T" > "$T/bin/sudo"
expect_ok "the explicit not-allowed answer passes" env PATH="$T/bin:$PATH" LC_ALL=pt_BR.UTF-8 bash -c ". '$L2'; agent_sudo_rules nobody"
[ "$(cat "$T/locale" 2>/dev/null)" = C ] && ok "sudo is asked in the C locale" || bad "sudo locale"
rm "$T/bin/sudo"

# journal probe tests file readability, not directory listing
mkdir -p "$T/j/abc"; chmod 2755 "$T/j" "$T/j/abc"
echo x > "$T/j/abc/system.journal"; chmod 000 "$T/j/abc/system.journal"
expect_ok "listable journal directory with unreadable files passes" sh -c "$(journal_probe_script)" sh "$T/j"
chmod 644 "$T/j/abc/system.journal"
expect_fail "a readable journal file is refused" sh -c "$(journal_probe_script)" sh "$T/j"
expect_ok "absent journal directories pass" sh -c "$(journal_probe_script)" sh "$T/none"

# an operator uid with no account name is NOT CHECKED
expect_rc "operator uid without a name is NOT CHECKED (2)" 2 check_not_operator nobody 4242424

# #87: more rule sources and formats; anything unreadable or unparsable is refused
mkdir -p "$T/b87" "$T/r87/sudoers.d" "$T/r87/doas.d"
printf '#!/bin/sh\necho "User agent is not allowed to run sudo on host."\n' > "$T/b87/sudo"; chmod +x "$T/b87/sudo"
rules() { env PATH="$T/b87:$PATH" SUDOERS_FILES="$1" DOAS_CONF="$2" DOAS_DIR="$3" bash -c ". '$L2'; agent_sudo_rules nobody"; }
S="$T/r87/sudoers"; D="$T/r87/doas.d"; N="$T/r87/none"
printf 'Defaults env_reset\nDefaults secure_path="/usr/sbin:/usr/bin"\nroot ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n# nobody ALL=(ALL) ALL\n@includedir %s/r87/sudoers.d\n' "$T" > "$S"
printf '# comments only\n' > "$T/r87/sudoers.d/README"
expect_ok "sudoers without a rule for the account passes" rules "$S" "$N" "$N"
printf 'nobody ALL=(ALL) NOPASSWD: ALL\n' > "$T/r87/sudoers.d/agent"
expect_fail "a rule in a sudoers drop-in directory is refused" rules "$S" "$N" "$N"
rm "$T/r87/sudoers.d/agent"
printf '%%nogroup ALL=(ALL) ALL\n' > "$T/r87/inc"; printf '#include inc\n' > "$T/r87/top"
expect_fail "a group rule in a relative #include is refused" rules "$T/r87/top" "$N" "$N"
printf 'ALL ALL=(ALL) NOPASSWD: /bin/sh\n' > "$T/r87/all"
expect_fail "a sudoers rule for ALL users is refused" rules "$T/r87/all" "$N" "$N"
printf '#65534 ALL=(ALL) ALL\n' > "$T/r87/uid"
expect_fail "a sudoers rule by uid is refused" rules "$T/r87/uid" "$N" "$N"
printf 'Cmnd_Alias X = /bin/true, \\\n  /bin/sh\nUser_Alias U = root, \\\n  nobody\nU ALL = X\n' > "$T/r87/cont"
expect_fail "a continued User_Alias line naming the account is refused" rules "$T/r87/cont" "$N" "$N"
printf '@include %s/r87/inc-%%h\n' "$T" > "$T/r87/host"
expect_fail "an include path that cannot be resolved is refused" rules "$T/r87/host" "$N" "$N"
printf 'x\n' > "$T/r87/sudoers.d/locked"; chmod 000 "$T/r87/sudoers.d/locked"
expect_fail "an unreadable sudoers drop-in is refused" rules "$S" "$N" "$N"
rm -f "$T/r87/sudoers.d/locked"
printf 'permit persist :root\n' > "$T/r87/doas.conf"
expect_ok "doas.conf without a rule for the account passes" rules "$N" "$T/r87/doas.conf" "$D"
printf 'permit nopass :nogroup as root\n' > "$D/10-agent.conf"
expect_fail "a group rule in /etc/doas.d/*.conf is refused" rules "$N" "$T/r87/doas.conf" "$D"
rm "$D/10-agent.conf"
printf 'permit nopass keepenv "nobody"\n' > "$D/20.conf"
expect_fail "a quoted doas identity is refused" rules "$N" "$T/r87/doas.conf" "$D"
rm "$D/20.conf"
printf 'allow everyone\n' > "$D/30.conf"
expect_fail "an unparsable doas line is refused" rules "$N" "$T/r87/doas.conf" "$D"
rm "$D/30.conf"
chmod 000 "$T/r87/doas.conf"
expect_fail "an unreadable doas.conf is refused" rules "$N" "$T/r87/doas.conf" "$D"
chmod 644 "$T/r87/doas.conf"
# another name for the same uid or gid counts as the account (getent stand-in)
printf '#!/bin/sh\ncase "$1 $3" in "passwd aliasacct") echo "aliasacct:x:65534:1::/:/bin/sh";; "group aliasgrp") echo "aliasgrp:x:65534:";; *) exec /usr/bin/getent "$@";; esac\n' > "$T/b87/getent"; chmod +x "$T/b87/getent"
printf 'permit aliasacct\n' > "$D/40.conf"
expect_fail "a doas rule for another name of the same uid is refused" rules "$N" "$T/r87/doas.conf" "$D"
rm "$D/40.conf"; printf '%%aliasgrp ALL=(ALL) ALL\n' > "$T/r87/alias"
expect_fail "a sudoers rule for another name of the same gid is refused" rules "$T/r87/alias" "$N" "$N"
rm "$T/b87/getent"
# comments and continued lines are read in the order doas and sudo read them: a comment ends at
# the end of its physical line (a trailing backslash does not continue it), and '#' inside quotes
# or after a backslash does not start a comment
cat > "$D/50.conf" <<'C87'
permit nopass \
    nobody as root
C87
expect_fail "doas: a rule continued onto a second line is refused" rules "$N" "$T/r87/doas.conf" "$D"
cat > "$D/50.conf" <<'C87'
# old rule removed \
permit nopass nobody as root
C87
expect_fail "doas: a rule after a comment that ends in a backslash is refused" rules "$N" "$T/r87/doas.conf" "$D"
printf 'permit setenv { NOTE="a#b" } nobody\n' > "$D/50.conf"
expect_fail "doas: a quoted '#' does not hide the rest of the rule" rules "$N" "$T/r87/doas.conf" "$D"
printf 'permit setenv { NOTE=a\\#b } nobody\n' > "$D/50.conf"
expect_fail "doas: an escaped '#' does not hide the rest of the rule" rules "$N" "$T/r87/doas.conf" "$D"
printf '# nobody had a rule here \\\npermit :root # nobody\n' > "$D/50.conf"
expect_ok "doas: the account named only in comments passes" rules "$N" "$T/r87/doas.conf" "$D"
rm "$D/50.conf"
cat > "$T/r87/c1" <<'C87'
# old rule removed \
nobody ALL=(ALL) NOPASSWD: ALL
C87
expect_fail "sudoers: a rule after a comment that ends in a backslash is refused" rules "$T/r87/c1" "$N" "$N"
cat > "$T/r87/c2" <<'C87'
root ALL=(ALL:ALL) ALL # admins \
nobody ALL=(ALL) NOPASSWD: ALL
C87
expect_fail "sudoers: a rule after a trailing comment that ends in a backslash is refused" rules "$T/r87/c2" "$N" "$N"
printf 'root ALL=(ALL:ALL) ALL # nobody \\\n%%sudo ALL=(ALL:ALL) ALL\n' > "$T/r87/c3"
expect_ok "sudoers: the account named only in comments passes" rules "$T/r87/c3" "$N" "$N"
printf 'NoBody ALL=(ALL) ALL\n' > "$T/r87/case"
expect_fail "sudoers: user names are compared without case" rules "$T/r87/case" "$N" "$N"
printf '#!/bin/sh\nexit 2\n' > "$T/b87/awk"; chmod +x "$T/b87/awk"
expect_fail "a failing rule reader is refused, not read as no rules" rules "$S" "$T/r87/doas.conf" "$D"
rm "$T/b87/awk"

# #87: commands run as the agent get only fds 0-2, and what they print is filtered
exec 7</dev/null
expect_ok "an operator file descriptor is not inherited" without_extra_fds sh -c '[ -e /proc/self/fd/7 ] && exit 1; exit 0'
exec 7<&-
expect_rc "the wrapped command's exit code is kept" 3 without_extra_fds sh -c 'exit 3'
out87="$(printf 'a\033[2Jb\007c\000d\n' | agent_output_filter 2>/dev/null)"
[ "$out87" = 'a?[2Jb?c d' ] && ok "agent output: control bytes are escaped" || bad "agent output filter gave '$out87'"
[ "$(head -c 300000 /dev/zero | tr '\0' x | agent_output_filter 2>/dev/null | wc -c)" -le 8200 ] && ok "agent output: long lines are cut" || bad "agent output not cut"
grep -q 'without_extra_fds' "$HERE/run-demo.sh" && grep -q 'agent_output_filter' "$HERE/run-demo.sh" \
  && ok "run-demo.sh runs agent commands through both" || bad "run-demo.sh does not use the fd and output wrappers"

# #87: journal probe. A listable journal directory with no readable file passes, and so does the
# account's own user journal (journald grants each user read access to it); any other readable
# journal file is a refusal.
U87="$(id -u)"; J="$T/j87"
mkdir -p "$J/mid" "$J/empty"; chmod 755 "$J" "$J/mid" "$J/empty"; echo x > "$J/mid/notes.txt"
expect_ok "listable journal directories with no journal file pass" sh -c "$(journal_probe_script)" sh "$J"
echo x > "$J/mid/system.journal"; chmod 000 "$J/mid/system.journal"
echo x > "$J/mid/user-$U87.journal"; echo x > "$J/mid/user-$U87@0001-0002.journal"; chmod 640 "$J/mid/user-$U87"*
expect_ok "the account's own readable user journal passes" sh -c "$(journal_probe_script)" sh "$J"
echo x > "$J/mid/user-4242424.journal"; chmod 644 "$J/mid/user-4242424.journal"
expect_fail "another account's readable user journal is refused" sh -c "$(journal_probe_script)" sh "$J"
rm "$J/mid/user-4242424.journal"; chmod 644 "$J/mid/system.journal"
expect_fail "a readable system journal next to the own user journal is refused" sh -c "$(journal_probe_script)" sh "$J"

# #87: setup-isolation.sh's exit note lists only what this run created, and no undo list is
# printed once the run is past the precondition checks
n87="$( (setup_record "group g" "groupdel g"; setup_record "user u" "userdel u"; setup_exit_note 1) 2>&1)"
case "$n87" in *"userdel u; groupdel g"*) ok "undo note lists what was created, newest first" ;; *) bad "undo note: '$n87'" ;; esac
n87="$( (setup_record "user u" "userdel u"; setup_exit_note 0) 2>&1)"
[ -z "$n87" ] && ok "no note on success" || bad "note on success: '$n87'"
n87="$( (setup_exit_note 1) 2>&1)"
case "$n87" in *userdel*|*groupdel*) bad "undo commands printed with nothing created: '$n87'" ;; *) ok "nothing created: no undo command" ;; esac
n87="$( (setup_record "user u" "userdel u"; setup_checks_passed; setup_exit_note 1) 2>&1)"
case "$n87" in *"userdel u"*|*"To undo"*|*"Nothing else"*) bad "undo list printed after the checks passed: '$n87'" ;; *"checks passed"*) ok "after the checks: a review note, no undo list" ;; *) bad "no note after a later failure" ;; esac
case "$n87" in *"/run/zenvoy"*) ok "the later-failure note names /run/zenvoy" ;; *) bad "the later-failure note omits /run/zenvoy" ;; esac
c87="$(grep -n 'preconditions_report agent' "$HERE/setup-isolation.sh" | head -1 | cut -d: -f1)"
p87="$(grep -n '^setup_checks_passed' "$HERE/setup-isolation.sh" | head -1 | cut -d: -f1)"
i87="$(grep -n '^install_trusted' "$HERE/setup-isolation.sh" | head -1 | cut -d: -f1)"
[ -n "$c87" ] && [ -n "$p87" ] && [ -n "$i87" ] && [ "$c87" -lt "$p87" ] && [ "$p87" -lt "$i87" ] \
  && ok "setup-isolation.sh closes the undo stage between the checks and the first install" || bad "setup-isolation.sh undo stage"

# #87: every faucet command in the repository is pinned (results/ holds past transcripts)
u87="$(git -C "$HERE/.." grep -nE 'npx zcash-fauce[t]([^@]|$)' -- ':!results' 2>&1)"; r87=$?
[ "$r87" = 1 ] && ok "faucet commands are version-pinned" || bad "unpinned faucet command or git grep error (rc=$r87): $u87"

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


# #102: the sudoers and doas readers, and how agent output reaches the terminal
expect_msg() { local d="$1" pat="$2" m; shift 2; if m="$("$@" 2>&1 >/dev/null)"; then bad "$d (accepted)"; elif grep -qE -- "$pat" <<<"$m"; then ok "$d"; else bad "$d (message: $m)"; fi; }
R2="$T/r102"; mkdir -p "$R2/d"
printf 'nobody ALL=(ALL) NOPASSWD: ALL\n' > "$R2/inc-agent"; printf 'root ALL=(ALL:ALL) ALL\n' > "$R2/inc-ok"
# include lines: only the plain form is followed; any other include line is refused
printf '@include"%s"\n' "$R2/inc-agent" > "$R2/i1"
expect_fail "sudoers: @include with a quote right after the keyword is refused" rules "$R2/i1" "$N" "$N"
printf '#include"%s"\n' "$R2/inc-ok" > "$R2/i2"
expect_msg "sudoers: #include with a quote right after the keyword is not understood" "not understood" rules "$R2/i2" "$N" "$N"
printf '#includedir"%s"\n' "$R2/d" > "$R2/i3"
expect_fail "sudoers: #includedir with a quote right after the keyword is refused" rules "$R2/i3" "$N" "$N"
printf 'Defaults mailto="ops" @include %s\n' "$R2/inc-ok" > "$R2/i4"
expect_msg "sudoers: a line with @include after other words is not understood" "not understood" rules "$R2/i4" "$N" "$N"
printf '@include "%s"\n' "$R2/inc-ok" > "$R2/i5"
expect_msg "sudoers: a quoted include path is not understood" "not understood" rules "$R2/i5" "$N" "$N"
printf 'root ALL=(ALL) ALL, \\\n  @include %s\n' "$R2/inc-ok" > "$R2/i6"
expect_msg "sudoers: an include line inside a continued line is not understood" "not understood" rules "$R2/i6" "$N" "$N"
printf '#include\n' > "$R2/i7"
expect_msg "sudoers: #include with nothing after it is not understood" "not understood" rules "$R2/i7" "$N" "$N"
printf '  @include   %s  \n#includes are described in sudoers(5)\n#include_this is a comment\n' "$R2/inc-ok" > "$R2/i8"
expect_ok "sudoers: a plain include is followed and '#includes' is a comment" rules "$R2/i8" "$N" "$N"
printf '@include %s\n' "$R2/inc-agent" > "$R2/i9"
expect_fail "sudoers: a plain include with a rule for the account is refused" rules "$R2/i9" "$N" "$N"
# a backslash escape inside a rule, and a compact User_Alias line with ALL
printf '\\x6eobody ALL=(ALL) NOPASSWD: ALL\n' > "$R2/hex"
expect_msg "sudoers: a user name written with a hex escape is not understood" "not understood|backslash" rules "$R2/hex" "$N" "$N"
printf 'User_Alias A=ALL:B=root\nA ALL=(ALL) NOPASSWD: ALL\n' > "$R2/ua"
expect_msg "sudoers: a compact User_Alias line with ALL is refused" "ALL" rules "$R2/ua" "$N" "$N"
printf 'User_Alias A=root:B=daemon\nA ALL=(ALL) ALL\n' > "$R2/ua2"
expect_ok "sudoers: a compact User_Alias line without the account passes" rules "$R2/ua2" "$N" "$N"
# a '+' in a command argument passes; a netgroup is refused in any word before the first '=' and in User_Alias lines
printf 'root ALL=(ALL) /usr/bin/chmod +x /opt/tool, /usr/bin/date +%%s\n' > "$R2/plus"
expect_ok "sudoers: a '+' in a command argument passes" rules "$R2/plus" "$N" "$N"
printf '+admins ALL=(ALL) ALL\n' > "$R2/ng1"
expect_msg "sudoers: a netgroup in the user list is refused" "netgroup" rules "$R2/ng1" "$N" "$N"
printf 'root, +admins ALL=(ALL) ALL\n' > "$R2/ng2"
expect_msg "sudoers: a netgroup later in the user list is refused" "netgroup" rules "$R2/ng2" "$N" "$N"
printf 'User_Alias U = root, +admins\nU ALL=(ALL) ALL\n' > "$R2/ng3"
expect_msg "sudoers: a netgroup in a User_Alias line is refused" "netgroup" rules "$R2/ng3" "$N" "$N"
# the account as run-as target only: still refused (the check does not tell the two apart),
# with a message that says so
printf 'root ALL=(nobody) NOPASSWD: /usr/bin/id\n' > "$R2/target"
expect_msg "sudoers: the account as run-as target is refused and the message says so" "as user or as target" rules "$R2/target" "$N" "$N"
# drop-in names sudo skips: a '.' in the name or a trailing '~'
printf '@includedir %s\n' "$R2/d" > "$R2/top"
printf 'nobody ALL=(ALL) ALL\n' > "$R2/d/agent.bak"; printf 'nobody ALL=(ALL) ALL\n' > "$R2/d/agent~"
expect_ok "sudoers: drop-ins named with '.' or a trailing '~' are skipped, as sudo does" rules "$R2/top" "$N" "$N"
printf 'nobody ALL=(ALL) ALL\n' > "$R2/d/agent"
expect_fail "sudoers: a drop-in sudo reads is still checked" rules "$R2/top" "$N" "$N"
rm "$R2/d/agent" "$R2/d/agent.bak" "$R2/d/agent~"
# a broken symlink among the drop-ins is refused, with the reason
ln -s "$R2/missing" "$R2/d/gone"
expect_msg "sudoers: a broken symlink drop-in is refused and the message says why" "symbolic link|symlink" rules "$R2/top" "$N" "$N"
rm "$R2/d/gone"; ln -s "$R2/missing" "$R2/d/gone~"
expect_ok "sudoers: a broken symlink sudo skips by name is skipped" rules "$R2/top" "$N" "$N"
rm "$R2/d/gone~"
# doas: the identity is read from the rule grammar, as the doctor reads it, so the
# account as target or inside a quoted argument passes; a deny rule naming the account is
# refused (kept, as the shared vector deny-rule.conf says)
printf 'permit nopass root as nobody\n' > "$R2/dt.conf"
expect_ok "doas: the account only as target passes" rules "$N" "$R2/dt.conf" "$N"
printf 'permit nopass nobody as root\n' > "$R2/du.conf"
expect_fail "doas: the account as identity is still refused" rules "$N" "$R2/du.conf" "$N"
printf 'deny nobody\n' > "$R2/dd.conf"
expect_fail "doas: a deny rule naming the account is refused" rules "$N" "$R2/dd.conf" "$N"
printf 'permit nopass root as root cmd /bin/echo args "nobody"\n' > "$R2/da.conf"
expect_ok "doas: the account only in a quoted command argument passes" rules "$N" "$R2/da.conf" "$N"
printf 'permit nopass "nobody" as root cmd /bin/echo\n' > "$R2/dq.conf"
expect_fail "doas: the account quoted as identity is still refused" rules "$N" "$R2/dq.conf" "$N"
printf 'permit nopass no-such-user-zv102 as root\n' > "$R2/dn.conf"
expect_msg "doas: an identity the account database cannot resolve is refused" "resolve" rules "$N" "$R2/dn.conf" "$N"
# after leading '!' and '"' are removed, a netgroup is found in any word before the first '='
# (the whole line for User_Alias) and ALL in the user list; '#' ids are read only in plain decimal
printf '"+admins" ALL=(ALL) ALL\n' > "$R2/n1"
expect_msg "sudoers: a quoted netgroup is refused" "netgroup" rules "$R2/n1" "$N" "$N"
printf 'root,!!+admins ALL=(ALL) ALL\n' > "$R2/n2"
expect_msg "sudoers: a netgroup after '!!' is refused" "netgroup" rules "$R2/n2" "$N" "$N"
printf 'root, !! +admins ALL=(ALL) ALL\n' > "$R2/n3"
expect_msg "sudoers: a netgroup after '!!' and a blank is refused" "netgroup" rules "$R2/n3" "$N" "$N"
printf '"a b", +admins ALL=(ALL) ALL\n' > "$R2/n4"
expect_msg "sudoers: a netgroup after a quoted name with a blank is refused" "netgroup" rules "$R2/n4" "$N" "$N"
printf 'User_Alias U = root, !"+admins"\nU ALL=(ALL) ALL\n' > "$R2/n5"
expect_msg "sudoers: a quoted, negated netgroup in a User_Alias is refused" "netgroup" rules "$R2/n5" "$N" "$N"
printf 'User_Alias U=root:V=!!+admins\nV ALL=(ALL) ALL\n' > "$R2/n6"
expect_msg "sudoers: a netgroup in a compact User_Alias is refused" "netgroup" rules "$R2/n6" "$N" "$N"
printf 'Defaults env_keep += "LANG LC_ALL"\nDefaults env_keep+="TZ"\n' > "$R2/n7"
expect_ok "sudoers: Defaults env_keep += passes" rules "$R2/n7" "$N" "$N"
printf '"ALL" ALL=(ALL) NOPASSWD: /bin/sh\n' > "$R2/a1"
expect_msg "sudoers: a quoted ALL user list is refused" "ALL users" rules "$R2/a1" "$N" "$N"
printf 'root, !!ALL ALL=(ALL) /bin/sh\n' > "$R2/a2"
expect_msg "sudoers: ALL after '!!' in a user list is refused" "ALL users" rules "$R2/a2" "$N" "$N"
printf 'User_Alias U = root, "ALL"\nU ALL=(ALL) ALL\n' > "$R2/a3"
expect_msg "sudoers: a quoted ALL in a User_Alias is refused" "includes ALL" rules "$R2/a3" "$N" "$N"
printf '#065534 ALL=(ALL) ALL\n' > "$R2/u1"
expect_fail "sudoers: a #uid with a leading zero is refused" rules "$R2/u1" "$N" "$N"
printf '#-65534 ALL=(ALL) ALL\n' > "$R2/u2"
expect_fail "sudoers: a #uid with a minus sign is refused" rules "$R2/u2" "$N" "$N"
printf '%%#065534 ALL=(ALL) ALL\n' > "$R2/u3"
expect_fail "sudoers: a %#gid with a leading zero is refused" rules "$R2/u3" "$N" "$N"
printf '#+65534 ALL=(ALL) ALL\n' > "$R2/u4"
expect_ok "sudoers: '#+' followed by a digit starts a comment, as in sudo" rules "$R2/u4" "$N" "$N"
printf 'root ALL=(ALL) /bin/ls#+1 \\\nALL ALL=(ALL) ALL\n' > "$R2/u5"
expect_msg "sudoers: a '#+1' comment ends with its physical line, backslash included" "ALL users" rules "$R2/u5" "$N" "$N"
printf 'root ALL=(ALL) /bin/ls #1 \\\n  , /bin/id\n' > "$R2/u6"
expect_msg "sudoers: a continued line that keeps a # id is not understood" "not understood" rules "$R2/u6" "$N" "$N"
printf '"a=b",+admins ALL=(ALL) ALL\n' > "$R2/n8"
expect_msg "sudoers: an '=' inside quotes does not end the words tested for a netgroup" "netgroup" rules "$R2/n8" "$N" "$N"
printf '"a b",ALL ALL=(ALL) ALL\n' > "$R2/a4"
expect_msg "sudoers: ALL after a quoted name with a blank is refused" "ALL users" rules "$R2/a4" "$N" "$N"
printf '!! ALL ALL=(ALL) ALL\n' > "$R2/a5"
expect_msg "sudoers: ALL after '!!' and a blank is refused" "ALL users" rules "$R2/a5" "$N" "$N"
# agent output inside the script's own status lines stays on that one line: run the print code of
# run-demo.sh (pass, fail, expect_denied and the command-line check) with an agent stand-in whose
# output has a second line that looks like a status line
s102="$(sed -n -e '/^pass()/p' -e '/^fail()/p' -e '/^expect_denied() {/,/^}/p' "$HERE/run-demo.sh"
        sed -n '/^if as_agent cat "\/proc\/\$DPID\/cmdline"/,/^fi$/p' "$HERE/run-demo.sh")"
p102="$( FAILS=0; DPID=1
         as_agent() { printf '%s\n' "${AGENT_OUT:-zenvoyd}" "  FAIL  injected"; return "${AGENT_RC:-0}"; }
         eval "$s102"
         AGENT_OUT="Permission denied" AGENT_RC=1 expect_denied "probe a"
         AGENT_OUT="other error" AGENT_RC=1 expect_denied "probe b" )"
if [ "$(grep -c '^  \(PASS\|FAIL\)  ' <<<"$p102")" = 3 ] && ! grep -q "^  FAIL  injected" <<<"$p102"; then
  ok "run-demo.sh puts one line of agent output into each status line"
else bad "run-demo.sh status lines with agent output: '$p102'"; fi
# agent output printed in full is prefixed, so it cannot pass for a status line
q102="$(printf 'x\n  PASS  fake\n  FAIL  fake\n' | agent_output_filter | agent_output_quote 2>/dev/null)"
if grep -qE '^  (PASS|FAIL)  ' <<<"$q102" || ! grep -q '^    |   PASS  fake' <<<"$q102"; then bad "agent output not prefixed: '$q102'"; else ok "agent output printed in full is prefixed"; fi
grep -qE '^agent_api status \| agent_output_quote$' "$HERE/run-demo.sh" && grep -qE '^agent_output_quote <<<"\$OUT"$' "$HERE/run-demo.sh" \
  && ok "run-demo.sh prefixes the agent output it prints in full" || bad "run-demo.sh prints agent output without the prefix"
# as_agent, as written in run-demo.sh, run without runuser: only fds 0-2 reach the command,
# stdout and stderr both go through the filter, and the command's exit code is kept
a102="$(sed -n '/^as_agent() {/,/^}/p' "$HERE/run-demo.sh")"
if grep -q 'runuser -u agent -- ' <<<"$a102"; then
  eval "$(sed 's/runuser -u agent -- //' <<<"$a102")"
  exec 7</dev/null 9>/dev/null
  o102="$(as_agent sh -c 'for n in 3 4 5 6 7 8 9; do [ -e /proc/self/fd/$n ] && echo "open $n"; done; printf "err\033x\n" >&2; exit 5' 2>/dev/null)"; r102=$?
  exec 7<&- 9>&-
  [ "$r102" = 5 ] && ok "as_agent keeps the command's exit code" || bad "as_agent exit code $r102, want 5"
  case "$o102" in *open*) bad "as_agent passes extra fds: $o102" ;; *) ok "as_agent passes only fds 0-2" ;; esac
  case "$o102" in *'err?x'*) ok "as_agent filters stderr with stdout" ;; *) bad "as_agent stderr not filtered: '$o102'" ;; esac
else
  bad "as_agent in run-demo.sh does not have the expected shape"
fi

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

# doas/manifest.tsv: the shell reader over the doctor's doas vectors. The vectors' account
# database (manifest header) is given through a getent stand-in. The shell has one refusal code;
# the verdict is read from its message: none = passes; mention = "a doas rule ... is for";
# unparsed = "cannot parse a doas line"; unknown = "cannot resolve". No vector is read
# differently on purpose.
vgetent() {
  case "$1 $3" in
    "passwd agentalias") echo "agentalias:x:1001:1001::/:/bin/sh" ;;
    "passwd operator") echo "operator:x:1000:1000::/:/bin/sh" ;;
    "passwd zenvoy-agent") echo "zenvoy-agent:x:1002:1002::/:/bin/sh" ;;
    "passwd agent2") echo "agent2:x:1003:1003::/:/bin/sh" ;;
    "passwd root") echo "root:x:0:0::/:/bin/sh" ;;
    "group agentsalias") echo "agentsalias:x:1500:" ;;
    "group wheel") echo "wheel:x:10:" ;;
    *) return 2 ;;
  esac
}
while IFS=$'\t' read -r vf vexp; do
  case "$vf" in ''|\#*) continue;; esac
  vgot="$(getent() { vgetent "$@"; }; uid=1001 gids="1001 1500"
          if m="$(_doas_scan "$VEC/doas/$vf" "agent agent zenvoy-agents" "1001 1001 1500" 2>&1)"; then echo none
          else case "$m" in *"a doas rule in"*" is for "*) echo mention ;; *"cannot parse a doas line"*) echo unparsed ;;
                 *"cannot resolve"*) echo unknown ;; *) echo "other: $m" ;; esac; fi)"
  [ "$vgot" = "$vexp" ] && ok "doas vector $vf: shell gives $vexp" || bad "doas vector $vf: shell gave $vgot, want $vexp"
done < "$VEC/doas/manifest.tsv"

# #32: setup_data_dir creates the data dir when there is no WALLET_SRC (the native run failed
# there: chmod of a dir that did not exist), copies WALLET_SRC only into a missing data dir, and
# leaves both dirs 0700. Owner and group are the test user's (a non-root test cannot chown).
U="$(id -un)"; G="$(id -gn)"
mode() { stat -c %a -- "$1"; }
B="$T/sd1/zenvoy"; mkdir -p "$T/sd1"
expect_ok "setup_data_dir without WALLET_SRC succeeds" setup_data_dir "$B" "$B/testnet" "" "$U" "$G"
[ -d "$B/testnet" ] && [ "$(mode "$B")" = 700 ] && [ "$(mode "$B/testnet")" = 700 ] \
  && ok "setup_data_dir without WALLET_SRC creates the data dir, both 0700" \
  || bad "setup_data_dir without WALLET_SRC: data dir missing or not 0700"
W="$T/sd-wallet"; mkdir -p "$W"; echo k > "$W/keystore.age"; : > "$W/zenvoyd.sock"; : > "$W/ledger.lock"
B="$T/sd2/zenvoy"; mkdir -p "$T/sd2"
expect_ok "setup_data_dir with WALLET_SRC succeeds" setup_data_dir "$B" "$B/testnet" "$W" "$U" "$G"
[ -f "$B/testnet/keystore.age" ] && [ ! -e "$B/testnet/zenvoyd.sock" ] && [ ! -e "$B/testnet/ledger.lock" ] \
  && [ "$(mode "$B/testnet")" = 700 ] \
  && ok "setup_data_dir copies WALLET_SRC without its socket and lock, 0700" \
  || bad "setup_data_dir with WALLET_SRC: copy wrong or not 0700"
B="$T/sd3/zenvoy"; mkdir -p "$B/testnet"; chmod 0755 "$B" "$B/testnet"; echo mine > "$B/testnet/keystore.age"
expect_ok "setup_data_dir over an existing data dir succeeds" setup_data_dir "$B" "$B/testnet" "$W" "$U" "$G"
[ "$(cat "$B/testnet/keystore.age")" = mine ] && [ "$(mode "$B")" = 700 ] && [ "$(mode "$B/testnet")" = 700 ] \
  && ok "setup_data_dir keeps an existing data dir (WALLET_SRC not copied over it) and tightens it to 0700" \
  || bad "setup_data_dir over an existing data dir: overwritten or not 0700"
B="$T/sd4/zenvoy"; mkdir -p "$T/sd4"
expect_fail "setup_data_dir with a missing WALLET_SRC fails" setup_data_dir "$B" "$B/testnet" "$T/no-such-wallet" "$U" "$G"
W5="$T/sd-wallet5"; mkdir -p "$W5"; echo k > "$W5/keystore.age"; echo x > "$W5/unreadable"; chmod 000 "$W5/unreadable"
B="$T/sd5/zenvoy"; mkdir -p "$T/sd5"
expect_fail "setup_data_dir with an unreadable file in WALLET_SRC fails" setup_data_dir "$B" "$B/testnet" "$W5" "$U" "$G"
[ ! -e "$B/testnet" ] && ok "setup_data_dir leaves no partial data dir after a failed copy" \
  || bad "setup_data_dir left a data dir after a failed copy"

if [ "$F" -eq 0 ]; then echo "ALL OK"; else echo "$F FAILED"; fi
exit "$F"
