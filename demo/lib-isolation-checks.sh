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

# _sudoers_lines FILE : prints the logical lines of a sudoers file in the order sudo reads them
# (sudoers(5)), each with a one-letter tag and a space. On each physical line, a '#' outside
# double quotes, not escaped and not followed by a digit or by '-' and a digit (#uid) starts a comment that runs to the
# end of that line, trailing backslash included; then a backslash that is the last character of a
# line joins it to the next. Tags:
#   I  an include line, printed as it is. A line whose first non-blank character is '#' is one
#      when it starts with #include or #includedir followed by a blank, a quote or the end of the
#      line; any other line is one when it contains @include (the rule `zenvoyd doctor` uses,
#      ADR-0028 decision 9).
#   B  an include line inside a continued line (a physical line ending in a backslash, blanks
#      after it allowed, joins the next for this purpose): not understood.
#   U  a line with a backslash that is not the last character (an escape such as \x6e), or a
#      continued physical line that keeps a # id: not understood.
#   R  any other line, comments removed and continued lines joined.
# Exit code non-zero if the file cannot be read.
_sudoers_lines() {
  awk '
    function is_inc(s,   t) {
      t = s; sub(/^[ \t]+/, "", t)
      if (substr(t, 1, 1) == "#") return (t ~ /^#include(dir)?([ \t"]|$)/)
      return index(s, "@include") > 0
    }
    function joins(s,   t) { t = s; sub(/[ \t]+$/, "", t); return t ~ /\\$/ }
    {
      line = $0
      # Continued groups, read the way the doctor reads them: any include line in one, or the
      # joined text being one, is not understood.
      if (!gcont) { gfirst = joins(line); gjoin = ""; ginc = 0 }
      part = line
      if (joins(line)) { sub(/[ \t]+$/, "", part); part = substr(part, 1, length(part) - 1) }
      gjoin = gjoin part
      if (is_inc(line)) ginc = 1
      gcont = joins(line)
      if (gfirst && !gcont && (ginc || is_inc(gjoin))) print "B " gjoin
      if (!gfirst && is_inc(line)) { print "I " line; next }
      if (!cont) { q = 0; unk = 0 }
      out = ""; esc = 0; cut = 0; n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (esc) { out = out c; esc = 0; unk = 1; continue }
        if (c == "\\") { esc = 1; continue }
        if (c == "\"") { q = !q; out = out c; continue }
        if (!q && c == "#") { if (substr(line, i + 1, 1) !~ /[0-9]/ && substr(line, i + 1, 2) !~ /^-[0-9]/) { cut = 1; break } hid = 1 }
        out = out c
      }
      # sudo-rs reads a #digit after a command as a comment: a continued line that keeps a # id
      # is read differently by the two, so it is not understood.
      if (esc && !cut && hid) unk = 1
      hid = 0
      if (esc && !cut) { buf = buf out " "; cont = 1; next }
      print (unk ? "U " : "R ") buf out; buf = ""; cont = 0
    }
    END {
      if (gcont && gfirst && (ginc || is_inc(gjoin))) print "B " gjoin
      if (cont) print (unk ? "U " : "R ") buf
    }' "$1"
}

# _doas_lines FILE : prints one line per doas rule, read the way doas reads doas.conf(5) and the
# way `zenvoyd doctor` reads it (ADR-0028 decision 9): a backslash escapes the next character, and
# a backslash before the end of a line is dropped, joining the lines; double quotes group a word;
# outside quotes, space and tab end a word, '{' and '}' are words of their own, and an unescaped
# '#' starts a comment that runs to the end of the physical line (a trailing backslash does not
# continue it). Words are separated by the byte 0x1f and start with K (can be a keyword) or W (a
# plain word: quoted, holding a backslash-newline or an escaped brace, or the word after a
# backslash-newline between words). An unterminated quote, a trailing backslash at the end of the
# file or a 0x1f byte prints a line "!unparsed". Exit code non-zero if the file cannot be read.
_doas_lines() {
  awk '
    function eow() { if (inword) { out = out (nw++ ? US : "") (kwd ? "K" : "W") word; word = ""; inword = 0; kwd = 1 } }
    function unparsed() { print "!unparsed"; q = 0; esc = 0; word = ""; inword = 0; out = ""; nw = 0; kwd = 1; cont = 0 }
    BEGIN { US = sprintf("%c", 31); kwd = 1 }
    {
      line = $0; n = length(line); com = 0; bad = 0
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c == US) { bad = 1; break }
        if (esc) { if (c == "{" || c == "}") kwd = 0; word = word c; inword = 1; esc = 0; continue }
        if (c == "\\") { esc = 1; continue }
        if (q) { if (c == "\"") q = 0; else word = word c; continue }
        if (c == "\"") { q = 1; inword = 1; kwd = 0; continue }
        if (c == " " || c == "\t") { eow(); continue }
        if (c == "{" || c == "}") { eow(); out = out (nw++ ? US : "") "K" c; continue }
        if (c == "#") { eow(); com = 1; break }
        word = word c; inword = 1
      }
      if (bad) { unparsed(); next }
      if (esc && !com) { esc = 0; if (q) { unparsed(); next } kwd = 0; cont = 1; next }
      esc = 0; cont = 0
      if (q) { unparsed(); next }
      eow(); if (out != "") print out; out = ""; nw = 0; kwd = 1
    }
    END { if (cont) { print "!unparsed"; exit } eow(); if (out != "") print out }' "$1"
}

# _ident_match TOKEN NAMES NUMS : true if TOKEN (prefixes stripped by the caller) is one of the
# space separated NAMES or NUMS.
_ident_match() {
  local t="$1" x
  for x in $2 $3; do [ "$t" = "$x" ] && return 0; done
  return 1
}

# _ident_alias NAME KIND : true if NAME resolves through the account database to the account's uid
# (KIND user) or to one of its gids (KIND group), so another name for the same id counts. Reads
# uid and gids from agent_sudo_rules (dynamic scope).
_ident_alias() {
  local n="$1" db=passwd want="${uid:-}" x id
  if [ "$2" = group ]; then db=group; want="${gids:-}"; fi
  case "$n" in ''|-*|*/*) return 1 ;; esac
  id="$(getent "$db" -- "$n" 2>/dev/null | head -1 | cut -d: -f3)"
  [ -n "$id" ] || return 1
  for x in $want; do [ "$id" = "$x" ] && return 0; done
  return 1
}

# _sudoers_source_ok FILE : true if FILE is a readable regular file; else prints why, on stderr.
_sudoers_source_ok() {
  if [ -L "$1" ] && [ ! -e "$1" ]; then echo "refusing: sudoers source $1 is a symbolic link to a missing file; what it stands for cannot be checked" >&2; return 1; fi
  if [ ! -e "$1" ]; then echo "refusing: sudoers source $1 does not exist" >&2; return 1; fi
  if [ ! -f "$1" ]; then echo "refusing: sudoers source $1 is not a regular file" >&2; return 1; fi
  if [ ! -r "$1" ]; then echo "refusing: cannot read sudoers source $1" >&2; return 1; fi
  return 0
}

# _sudoers_scan FILE DEPTH NAMES NUMS : returns 1 if FILE, or anything it includes, has a line that
# names one of NAMES (account and groups) or another name for its ids, #uid / %#gid from NUMS,
# anywhere outside a comment (as user, as run-as target or elsewhere: the check does not tell them
# apart); ALL in the user list or a User_Alias; a netgroup or a word starting with ? or * before
# the first '=' or in a User_Alias; an include line or a backslash escape it does not understand; or
# if a source cannot be read. Drop-ins whose name holds a '.' or ends in '~' are skipped, as sudo
# skips them.
_sudoers_scan() {
  local file="$1" depth="$2" names="$3" nums="$4" line tag kw path f first t tok toks kind lines u w words masked
  if [ "$depth" -gt 8 ]; then echo "refusing: sudoers includes nest deeper than 8 at $file" >&2; return 1; fi
  _sudoers_source_ok "$file" || return 1
  lines="$(_sudoers_lines "$file")" || { echo "refusing: could not read sudoers source $file" >&2; return 1; }
  while IFS= read -r line; do
    tag="${line%% *}"; line="${line#?}"; line="${line# }"
    case "$tag" in
      R) line="${line#"${line%%[![:space:]]*}"}" ;;
      B) echo "refusing: an include line inside a continued line in $file is not understood" >&2; return 1 ;;
      U) echo "refusing: a sudoers line in $file is not understood (a backslash escape, or a # id on a continued line)" >&2; return 1 ;;
      I)
        # Only the plain form is followed: trimmed of blanks, the keyword, blanks, then a path of
        # letters, digits, / . _ and -.
        line="${line#"${line%%[![:blank:]]*}"}"; line="${line%"${line##*[![:blank:]]}"}"
        kw="${line%%[[:blank:]]*}"; path="${line#"$kw"}"; path="${path#"${path%%[![:blank:]]*}"}"
        case "$kw" in @include|@includedir|\#include|\#includedir) ;; *) kw="" ;; esac
        case "$path" in ''|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-]*) kw="" ;; esac
        [ -n "$kw" ] && [ "$path" != "$line" ] || { echo "refusing: sudoers include line in $file is not understood (only '@include /plain/path' and its #/dir forms are read)" >&2; return 1; }
        case "$path" in /*) ;; *) path="$(dirname -- "$file")/$path" ;; esac
        case "$kw" in
          *includedir)
            [ -e "$path" ] || continue
            if [ ! -d "$path" ] || [ ! -r "$path" ] || [ ! -x "$path" ]; then echo "refusing: cannot read sudoers directory $path" >&2; return 1; fi
            for f in "$path"/*; do
              [ -e "$f" ] || [ -L "$f" ] || continue
              case "${f##*/}" in *.*|*~) continue ;; esac
              [ -d "$f" ] && continue
              _sudoers_scan "$f" $((depth + 1)) "$names" "$nums" || return 1
            done ;;
          *) _sudoers_scan "$path" $((depth + 1)) "$names" "$nums" || return 1 ;;
        esac
        continue ;;
      *) echo "refusing: could not read sudoers source $file" >&2; return 1 ;;
    esac
    [ -n "$line" ] || continue
    # Words are tested after leading '!' and '"' are removed. A word that starts with '+' and a
    # name (a netgroup), with '?' or with '*' is looked for before the first '=' (the whole line
    # for User_Alias);
    # ALL in the user list (the first field, blanks inside quotes and around ',' and after '!'
    # kept in it) and in User_Alias lines.
    case "$line" in
      User_Alias[[:space:]]*) words="$(tr ',=:' '   ' <<<"${line#User_Alias}")"; first="" ;;
      *) # blanks and '=' inside double quotes are masked, so neither ends a word or the cut
         masked="$(awk '{ o = ""; q = 0; for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (c == "\"") q = !q; if (q && (c == " " || c == "\t" || c == "=")) c = "_"; o = o c } print o }' <<<"$line")"
         words="$(tr ',' ' ' <<<"${masked%%=*}")"
         first="$(sed -E 's/[[:space:]]*,[[:space:]]*/,/g; s/!+[[:space:]]+/!/g' <<<"$masked")"
         first="${first%%[[:space:]]*}" ;;
    esac
    read -ra toks <<<"$words"
    for u in "${toks[@]}"; do
      w="$u"; while :; do case "$w" in [\"!]*) w="${w#?}" ;; *) break ;; esac; done
      case "$w" in
        +?*|\?*|\**) echo "refusing: $file uses a netgroup or pattern ($u) before '=' or in a User_Alias, which this check cannot resolve" >&2; return 1 ;;
        ALL|ALL\") case "$line" in User_Alias[[:space:]]*) echo "refusing: a User_Alias in $file includes ALL" >&2; return 1 ;; esac ;;
      esac
    done
    IFS=, read -ra toks <<<"$first"
    for u in "${toks[@]}"; do
      w="$u"; while :; do case "$w" in [\"!]*) w="${w#?}" ;; *) break ;; esac; done
      case "$w" in ALL|ALL\") echo "refusing: a sudoers rule in $file applies to ALL users ($u)" >&2; return 1 ;; esac
    done
    read -ra toks <<<"$(tr -s '[:space:],=():!"' ' ' <<<"$line")"
    for tok in "${toks[@]}"; do
      t="${tok#%}"; t="${t#:}"
      case "$t" in
        \#*) case "${t#\#}" in ''|*[!0-9]*|0?*) echo "refusing: a sudoers line in $file has an id '$tok' not written in plain decimal, which is not understood" >&2; return 1 ;; esac
           _ident_match "${t#\#}" "" "$nums" && { echo "refusing: a sudoers line in $file names '$tok' (an id of the account; as user or as target, or elsewhere in the line: the check does not tell them apart)" >&2; return 1; } ;;
        *[!0-9]*) kind=user; case "$tok" in %*) kind=group ;; esac
           # sudo matches user and group names without case by default (case_insensitive_user,
           # case_insensitive_group); so does this check.
           if _ident_match "${t,,}" "${names,,}" "" || _ident_alias "$t" "$kind" || _ident_alias "${t,,}" "$kind"; then
             echo "refusing: a sudoers line in $file names '$tok' (the account or one of its groups; as user or as target, or elsewhere in the line: the check does not tell them apart)" >&2; return 1
           fi ;;
      esac
    done
  done <<<"$lines"
  return 0
}

# _doas_ident TOKEN NAMES NUMS : 0 if the doas identity TOKEN (':name' for a group) is not the
# account, 1 if it is the account, one of its groups or ids, or another name for one of its ids,
# 2 if the account database cannot resolve it (it may still be the account at run time). A
# number the database does not know is taken as an id, as doas takes it. Reads uid and gids from
# agent_sudo_rules (dynamic scope).
_doas_ident() {
  local tok="$1" t db=passwd want="${uid:-}" id x
  t="${tok#:}"; [ "$t" = "$tok" ] || { db=group; want="${gids:-}"; }
  _ident_match "$t" "$2" "$3" && return 1
  case "$t" in ''|-*|*/*) return 2 ;; esac
  id="$(getent "$db" -- "$t" 2>/dev/null | head -1 | cut -d: -f3)"
  if [ -n "$id" ]; then
    for x in $want; do [ "$id" = "$x" ] && return 1; done
    return 0
  fi
  case "$t" in *[!0-9]*) return 2 ;; esac
  return 0
}

# _doas_scan FILE NAMES NUMS : returns 1 if FILE cannot be read, has a rule doas would not parse
# (the grammar `permit|deny [options] identity [as target] [cmd command [args ...]]`, as
# `zenvoyd doctor` reads it), or has a rule whose identity is the account, one of its groups or
# ids, another name for one of its ids, or a name the account database cannot resolve. The
# target, the command and its arguments are not identities: naming the account there passes.
_doas_scan() {
  local file="$1" names="$2" nums="$3" line w n i key ident rc lines
  if [ ! -f "$file" ] || [ ! -r "$file" ]; then echo "refusing: cannot read doas rules $file" >&2; return 1; fi
  lines="$(_doas_lines "$file")" || { echo "refusing: could not read doas rules $file" >&2; return 1; }
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "$line" != '!unparsed' ] || { echo "refusing: cannot parse a doas line in $file" >&2; return 1; }
    IFS=$'\037' read -ra w <<<"$line"; n=${#w[@]}
    case "${w[0]}" in Kpermit|Kdeny) ;; *) echo "refusing: cannot parse a doas line in $file (not a permit or deny rule)" >&2; return 1 ;; esac
    i=1; ident=""
    while :; do
      [ "$i" -lt "$n" ] || { echo "refusing: cannot parse a doas line in $file (rule without an identity)" >&2; return 1; }
      case "${w[i]}" in
        Knopass|Knolog|Kpersist|Kkeepenv) i=$((i + 1)) ;;
        Ksetenv)
          [ "${w[i + 1]:-}" = 'K{' ] || { echo "refusing: cannot parse a doas line in $file (setenv without '{')" >&2; return 1; }
          i=$((i + 2)); while [ "$i" -lt "$n" ] && [ "${w[i]}" != 'K}' ]; do i=$((i + 1)); done
          [ "$i" -lt "$n" ] || { echo "refusing: cannot parse a doas line in $file (setenv without '}')" >&2; return 1; }
          i=$((i + 1)) ;;
        'K{'|'K}') echo "refusing: cannot parse a doas line in $file (unexpected brace)" >&2; return 1 ;;
        *) ident="${w[i]#?}"; i=$((i + 1)); break ;;
      esac
    done
    for key in as cmd; do
      [ "${w[i]:-}" = "K$key" ] || continue
      case "${w[i + 1]:-}" in ''|'K{'|'K}') echo "refusing: cannot parse a doas line in $file ('$key' without a word)" >&2; return 1 ;; esac
      i=$((i + 2))
      if [ "$key" = cmd ] && [ "${w[i]:-}" = Kargs ]; then i=$n; fi
    done
    [ "$i" -ge "$n" ] || { echo "refusing: cannot parse a doas line in $file (unexpected word after the identity)" >&2; return 1; }
    _doas_ident "$ident" "$names" "$nums"; rc=$?
    case "$rc" in
      1) echo "refusing: a doas rule in $file is for '$ident' (the account, one of its groups or ids)" >&2; return 1 ;;
      2) echo "refusing: $file has a doas rule for '$ident', which the account database cannot resolve" >&2; return 1 ;;
    esac
  done <<<"$lines"
  return 0
}

# agent_sudo_rules USER: returns 1 if sudo or doas grants USER (or a group of USER) any rule, or if
# a rule source exists that cannot be read or parsed. Sources: `sudo -l`, the sudoers files and
# everything they include (SUDOERS_FILES), doas.conf (DOAS_CONF) and DOAS_DIR/*.conf. All three
# can be overridden for tests. Rules from a directory service (LDAP, SSSD) are seen only through
# `sudo -l`.
agent_sudo_rules() {
  local user="$1" out names nums uid gids f conf="${DOAS_CONF:-/etc/doas.conf}" ddir="${DOAS_DIR:-/etc/doas.d}"
  if command -v sudo >/dev/null 2>&1; then
    # Fail closed: only the explicit "not allowed" answer (in the C locale) passes.
    out="$(LC_ALL=C LANGUAGE= sudo -n -l -U "$user" 2>&1 < /dev/null || true)"
    if grep -q "may run the following" <<<"$out" || ! grep -q "is not allowed to run sudo" <<<"$out"; then
      echo "refusing: sudo grants account '$user' rules or its answer was not understood: $(head -c 200 <<<"$out" | tr '\n' ' ')" >&2; return 1
    fi
  fi
  names="$(id -nG "$user" 2>/dev/null)" && gids="$(id -G "$user" 2>/dev/null)" && uid="$(id -u "$user" 2>/dev/null)" \
    || { echo "refusing: cannot list the ids and groups of '$user'" >&2; return 1; }
  names="$user $names"; nums="$uid $gids"
  for f in ${SUDOERS_FILES:-/etc/sudoers /etc/sudoers-rs}; do
    { [ -e "$f" ] || [ -L "$f" ]; } || continue
    _sudoers_scan "$f" 0 "$names" "$nums" || return 1
  done
  if [ -e "$conf" ] || [ -L "$conf" ]; then _doas_scan "$conf" "$names" "$nums" || return 1; fi
  if [ -e "$ddir" ]; then
    if [ ! -d "$ddir" ] || [ ! -r "$ddir" ] || [ ! -x "$ddir" ]; then echo "refusing: cannot read doas directory $ddir" >&2; return 1; fi
    for f in "$ddir"/*.conf; do
      { [ -e "$f" ] || [ -L "$f" ]; } || continue
      _doas_scan "$f" "$names" "$nums" || return 1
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

# without_extra_fds CMD... : runs CMD with only file descriptors 0, 1 and 2 open; keeps its exit code.
# Refuses (exit 1) if the open descriptors cannot be listed.
without_extra_fds() {
  (
    [ -d /proc/self/fd ] || { echo "refusing: cannot list open file descriptors" >&2; exit 1; }
    for fd in /proc/self/fd/*; do
      n="${fd##*/}"
      case "$n" in ''|*[!0-9]*) continue ;; esac
      [ "$n" -gt 2 ] && eval "exec $n>&-"
    done
    exec "$@"
  )
}

# agent_output_quote : stdin to stdout with every line prefixed "    | ", for agent output printed
# in full, so a line of it cannot pass for one of the script's own status lines.
agent_output_quote() { sed 's/^/    | /'; }

# agent_output_filter : stdin to stdout with NUL shown as a space, every other non-printable byte
# (escape sequences included) shown as '?', lines cut at 8192 bytes and at most 200 lines. Reads
# all input, so the writer never sees a broken pipe.
agent_output_filter() {
  LC_ALL=C tr '\000' ' ' | LC_ALL=C tr -c '[:print:]\n' '?' | LC_ALL=C awk 'NR <= 200 { print substr($0, 1, 8192) }'
}

# journal_probe_script : sh code, run as the agent with directories as arguments. Exits 1 if the
# agent can read any journal file there, other than its own user journal (user-<own uid>.journal and
# its archives, which journald makes readable to that user and which hold only that user's logs).
# Listing a directory is allowed by default and is not a refusal. If the uid is unknown, no file is
# exempt.
journal_probe_script() {
  printf '%s' 'u="$(id -u 2>/dev/null)"; case "$u" in ""|*[!0-9]*) u=;; esac
for d; do for f in "$d"/*.journal "$d"/*.journal~ "$d"/*/*.journal "$d"/*/*.journal~; do
  [ -r "$f" ] || continue
  if [ -n "$u" ]; then case "${f##*/}" in "user-$u.journal"|"user-$u@"*) continue;; esac; fi
  exit 1
done; done; exit 0'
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

# setup_data_dir BASE DATA WALLET_SRC OWNER GROUP : BASE and DATA end up owned by OWNER:GROUP and
# 0700. A missing DATA is copied from WALLET_SRC when one is given (without its socket and lock),
# and created empty otherwise; an existing DATA is kept and WALLET_SRC is not copied over it.
setup_data_dir() {
  local base="$1" data="$2" src="$3" owner="$4" group="$5"
  install -d -m 0700 -o "$owner" -g "$group" "$base" || return 1
  if [ ! -e "$data" ]; then
    if [ -n "$src" ]; then
      echo "WARNING: WALLET_SRC copies an existing wallet into the demo. Use a throwaway testnet wallet only, never one with real value." >&2
      cp -a -- "$src" "$data" || { rm -rf -- "$data"; return 1; }  # never leave a partial copy a rerun would keep
      rm -f -- "$data/zenvoyd.sock" "$data/ledger.lock" || return 1
    else
      install -d -m 0700 -o "$owner" -g "$group" "$data" || return 1
    fi
  elif [ -n "$src" ]; then
    echo "NOTE: $data already exists; WALLET_SRC is not copied over it." >&2
  fi
  chown -R -- "$owner:$group" "$base" || return 1
  chmod 0700 -- "$base" "$data"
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

# Bookkeeping for setup-isolation.sh: what this run created, and how to undo exactly that. Until
# setup_checks_passed is called, a failing exit prints the list and its undo commands (newest
# first); after it, a failing exit prints the list and asks for a review, with no undo commands,
# because later steps write files this list does not track.
SETUP_CREATED=""
SETUP_UNDO=""
SETUP_STAGE=checks

# setup_record DESC UNDO_COMMAND
setup_record() {
  SETUP_CREATED="${SETUP_CREATED:+$SETUP_CREATED, }$1"
  SETUP_UNDO="$2${SETUP_UNDO:+; $SETUP_UNDO}"
}

setup_checks_passed() { SETUP_STAGE=installing; }

# setup_exit_note RC : the note for an exit with code RC, on stderr. Nothing on success.
setup_exit_note() {
  [ "${1:-1}" -eq 0 ] && return 0
  if [ "$SETUP_STAGE" = checks ]; then
    if [ -n "$SETUP_CREATED" ]; then
      echo "NOTE: setup stopped before installing anything. This run created: $SETUP_CREATED. To undo exactly that: $SETUP_UNDO" >&2
    else
      echo "NOTE: setup stopped before installing anything; this run created no account or group." >&2
    fi
  else
    echo "NOTE: setup failed after the precondition checks passed. Accounts and groups this run created: ${SETUP_CREATED:-none}. Later steps may have written to /usr/local/bin, /var/lib/zenvoy, /run/zenvoy, /var/lib/zenvoy-merchant, /etc/zenvoy and /etc/hosts; review them before running again." >&2
  fi
}
