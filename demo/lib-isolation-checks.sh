#!/usr/bin/env bash
# DEMO ONLY. Precondition checks shared by setup-isolation.sh and run-demo.sh, sourced as root.
# The isolation claim holds only if the agent account has no path to root and does not read the
# daemon's logs (ADR-0023). These helpers refuse what is checkably false.
# Every function prints a reason on stderr and returns non-zero when the precondition fails.
# They are not a full `doctor` (#34): they cover groups, account identity, WSL and artefact ownership.

# Groups that give an account a path to root or to the daemon's logs.
ISOLATION_BAD_GROUPS="sudo wheel admin root docker lxd lxc disk adm systemd-journal"

# bad_groups "<space separated group names>" -> prints the offending names, returns 0 if none.
bad_groups() {
  local g b found=""
  for g in $1; do
    for b in $ISOLATION_BAD_GROUPS; do
      [ "$g" = "$b" ] && found="$found $g"
    done
  done
  if [ -n "$found" ]; then printf '%s\n' "${found# }"; return 1; fi
  return 0
}

# check_agent_account USER OPERATOR_UID... : USER must exist, must not be uid 0, must not share a
# uid with any operator uid given, and must not be in a group from ISOLATION_BAD_GROUPS.
check_agent_account() {
  local user="$1"; shift
  local uid groups bad op
  uid="$(id -u "$user" 2>/dev/null)" || { echo "refusing: account '$user' does not exist" >&2; return 1; }
  if [ "$uid" = 0 ]; then echo "refusing: '$user' is uid 0" >&2; return 1; fi
  for op in "$@"; do
    [ -n "$op" ] && [ "$uid" = "$op" ] && {
      echo "refusing: agent account '$user' has the operator's uid ($uid); the agent must be a separate account" >&2; return 1; }
  done
  groups="$(id -nG "$user")"
  if bad="$(bad_groups "$groups")"; then return 0; fi
  echo "refusing: agent account '$user' is in group(s) [$bad], which reach root or the daemon's logs" >&2
  return 1
}

# is_wsl: true on WSL (the demo was recorded there; the isolation claim is not made for it, #32).
is_wsl() { grep -qiE 'microsoft|wsl' /proc/sys/kernel/osrelease 2>/dev/null; }

# check_trusted_path PATH : PATH and every parent directory must be owned by root and not writable
# by group or other (symlinks resolved first). Root-run scripts must never take artefacts from a
# tree another account can write (RT2-H1).
check_trusted_path() {
  local p real
  real="$(readlink -f -- "$1")" || { echo "refusing: cannot resolve $1" >&2; return 1; }
  [ -e "$real" ] || { echo "refusing: $1 does not exist" >&2; return 1; }
  p="$real"
  while :; do
    local owner mode
    owner="$(stat -c %u -- "$p")"; mode="$(stat -c %a -- "$p")"
    if [ "$owner" != 0 ]; then echo "refusing: $p is not owned by root (uid $owner)" >&2; return 1; fi
    if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then echo "refusing: $p is writable by group or other (mode $mode)" >&2; return 1; fi
    [ "$p" = / ] && break
    p="$(dirname -- "$p")"
  done
  return 0
}

# install_trusted SRC DEST : check_trusted_path SRC, print its SHA-256, then install it 0755 root.
install_trusted() {
  check_trusted_path "$1" || return 1
  printf 'sha256 %s  %s\n' "$(sha256sum -- "$1" | cut -d' ' -f1)" "$1"
  install -m 0755 -o root -g root "$1" "$2"
}
