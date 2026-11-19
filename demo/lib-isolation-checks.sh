#!/usr/bin/env bash
# DEMO ONLY. Precondition checks shared by setup-isolation.sh and run-demo.sh, sourced as root (ADR-0023).
# Requirement: the agent has no path to root, is not the operator's account, and does not read the
# daemon's logs. The group list below is one signal among several, not the definition.
# Return codes: 0 = checked and fine, 1 = refused (reason on stderr), 2 = NOT CHECKED (reason on stderr).
# These are not a full `doctor` (#34).

ISOLATION_BAD_GROUPS="sudo wheel admin root docker dockerroot lxd lxc incus incus-admin libvirt disk adm systemd-journal input staff"
AGENTS_GROUP="${AGENTS_GROUP:-zenvoy-agents}"

# bad_groups "<space separated group names>" -> prints the offending names, returns 1 if any.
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

# agent_sudo_rules USER: returns 1 if sudo or doas grants USER (or a group of USER) any rule.
# DOAS_CONF can be overridden for tests.
agent_sudo_rules() {
  local user="$1" out groups g conf="${DOAS_CONF:-/etc/doas.conf}"
  if command -v sudo >/dev/null 2>&1; then
    # Fail closed: only the explicit "not allowed" answer (in the C locale) passes.
    out="$(LC_ALL=C LANGUAGE= sudo -n -l -U "$user" 2>&1 < /dev/null || true)"
    if grep -q "may run the following" <<<"$out" || ! grep -q "is not allowed to run sudo" <<<"$out"; then
      echo "refusing: sudo grants account '$user' rules or its answer was not understood: $(head -c 200 <<<"$out" | tr '\n' ' ')" >&2; return 1
    fi
  fi
  if [ -r "$conf" ]; then
    groups="$(id -nG "$user" 2>/dev/null)"
    for g in "$user" $groups; do
      if grep -E '^[[:space:]]*(permit|deny)' "$conf" | grep -qwF -- "$g"; then
        echo "refusing: doas.conf mentions '$g' (account '$user')" >&2; return 1
      fi
    done
  fi
  return 0
}

# check_agent_account USER OPERATOR_UID : USER exists, is not uid 0, is not the operator's uid,
# has no sudo/doas rules and is in no group of ISOLATION_BAD_GROUPS.
check_agent_account() {
  local user="$1" op="${2:-}" uid groups bad
  uid="$(id -u "$user" 2>/dev/null)" || { echo "refusing: account '$user' does not exist" >&2; return 1; }
  if [ "$uid" = 0 ]; then echo "refusing: '$user' is uid 0" >&2; return 1; fi
  if [ -n "$op" ] && [ "$uid" = "$op" ]; then
    echo "refusing: agent account '$user' has the operator's uid ($uid)" >&2; return 1
  fi
  groups="$(id -nG "$user")"
  if ! bad="$(bad_groups "$groups")"; then
    echo "refusing: agent account '$user' is in group(s) [$bad], which reach root or the daemon's logs" >&2
    return 1
  fi
  agent_sudo_rules "$user" || return 1
  return 0
}

# operator_uid : the uid of the human operator, or empty when unknown. Order: login uid, then
# the variables sudo, pkexec and doas set. LOGINUID_FILE can be overridden for tests.
operator_uid() {
  local f="${LOGINUID_FILE:-/proc/self/loginuid}" v
  if [ -r "$f" ]; then
    v="$(cat "$f" 2>/dev/null)"
    case "$v" in ''|*[!0-9]*|4294967295) ;; *) printf '%s\n' "$v"; return 0;; esac
  fi
  [ -n "${SUDO_UID:-}" ] && { printf '%s\n' "$SUDO_UID"; return 0; }
  [ -n "${PKEXEC_UID:-}" ] && { printf '%s\n' "$PKEXEC_UID"; return 0; }
  if [ -n "${DOAS_USER:-}" ]; then id -u "$DOAS_USER" 2>/dev/null && return 0; fi
  return 0
}

# check_not_operator USER OPERATOR_UID : the operator must be known; USER must not be the operator
# and the operator must not be a member of the agents group. Returns 2 (NOT CHECKED) if unknown.
check_not_operator() {
  local user="$1" op="${2:-}" uid opname
  if [ -z "$op" ]; then
    echo "NOT CHECKED: the operator's identity is unknown (direct root login, no login uid), so 'not the operator's account' was not verified" >&2
    return 2
  fi
  uid="$(id -u "$user" 2>/dev/null)" || { echo "refusing: account '$user' does not exist" >&2; return 1; }
  if [ "$uid" = "$op" ]; then echo "refusing: '$user' is the operator's account" >&2; return 1; fi
  if [ "$op" != 0 ]; then
    opname="$(id -nu "$op" 2>/dev/null)" || { echo "NOT CHECKED: operator uid $op has no account name, so its membership in '$AGENTS_GROUP' was not verified" >&2; return 2; }
    if grep -qw -- "$AGENTS_GROUP" <<<"$(id -nG "$opname")"; then
      echo "refusing: the operator account '$opname' is a member of '$AGENTS_GROUP'" >&2; return 1
    fi
  fi
  return 0
}

# agents_group_members : accounts in the agents group (supplementary or primary).
agents_group_members() {
  local gid
  getent group "$AGENTS_GROUP" | cut -d: -f4 | tr ',' '\n'
  gid="$(getent group "$AGENTS_GROUP" | cut -d: -f3)"
  [ -n "$gid" ] && getent passwd | awk -F: -v g="$gid" '$4 == g { print $1 }'
}

# check_all_agents : check_agent_account for every member of the agents group.
check_all_agents() {
  local m op="${1:-}" seen=""
  for m in $(agents_group_members | sort -u); do
    check_agent_account "$m" "$op" || return 1
    seen="$seen $m"
  done
  return 0
}

# journal_probe_script : sh code, run as the agent with directories as arguments. Exits 1 if the
# agent can read any journal file there (listing a directory is allowed by default and is not a leak).
journal_probe_script() {
  printf '%s' 'for d; do for f in "$d"/*/*.journal "$d"/*/*.journal~; do [ -r "$f" ] && exit 1; done; done; exit 0'
}

# is_wsl: true on WSL, where the claim is not made (#32).
is_wsl() { grep -qiE 'microsoft|wsl' /proc/sys/kernel/osrelease 2>/dev/null; }

# check_trusted_path PATH : PATH and every parent directory, symlinks resolved, are owned by root
# and not writable by group or other.
check_trusted_path() {
  local p real owner mode
  real="$(readlink -f -- "$1")" || { echo "refusing: cannot resolve $1" >&2; return 1; }
  [ -e "$real" ] || { echo "refusing: $1 does not exist" >&2; return 1; }
  p="$real"
  while :; do
    owner="$(stat -c %u -- "$p")"; mode="$(stat -c %a -- "$p")"
    if [ "$owner" != 0 ]; then echo "refusing: $p is not owned by root (uid $owner)" >&2; return 1; fi
    if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then echo "refusing: $p is writable by group or other (mode $mode)" >&2; return 1; fi
    [ "$p" = / ] && break
    p="$(dirname -- "$p")"
  done
  return 0
}

# install_trusted SRC DEST : checks, hashes and installs the same resolved file.
install_trusted() {
  local real
  real="$(readlink -f -- "$1")" || { echo "refusing: cannot resolve $1" >&2; return 1; }
  check_trusted_path "$real" || return 1
  printf 'sha256 %s  %s\n' "$(sha256sum -- "$real" | cut -d' ' -f1)" "$real"
  install -m 0755 -o root -g root "$real" "$2"
}

# preconditions_report AGENT : runs the account checks and prints one line per check. Lines that
# passed start with "CHECK", lines that could not run with "NOT CHECKED"; neither is a PASS line,
# so the PASS count of the attack demo stays the count of attack checks. Returns 1 if refused.
preconditions_report() {
  local agent="$1" op rc
  op="$(operator_uid)"
  check_agent_account "$agent" "$op" || return 1
  echo "  CHECK        agent account '$agent': not root, no sudo/doas rule, no listed group"
  check_all_agents "$op" || return 1
  echo "  CHECK        every member of '$AGENTS_GROUP' passes the same checks"
  check_not_operator "$agent" "$op"; rc=$?
  case "$rc" in
    0) echo "  CHECK        the agent account is not the operator's account (uid $op) and the operator is not in '$AGENTS_GROUP'" ;;
    2) echo "  NOT CHECKED  the operator's account could not be identified; the agent must not be it" ;;
    *) return 1 ;;
  esac
  return 0
}
