#!/usr/bin/env bash
# Checks that everything docs/PROOF.md cites exists. Offline, read-only.
# It does not check that a proof supports its claim.
set -euo pipefail
cd "$(dirname "$0")/.."
proof=docs/PROOF.md
recheck=results/20261222T1112Z-proof-txid-recheck.txt
fail=0
ranged() { # ids on stdin, with every "I-a to I-b" expanded
  local t; t=$(cat)
  while read -r a _ b; do
    [ -z "$a" ] || seq -f 'I-%03g' "$((10#${a#I-}))" "$((10#${b#I-}))"
  done < <(grep -oE 'I-[0-9]{3} to I-[0-9]{3}' <<<"$t")
  grep -oE 'I-[0-9]{3}' <<<"$t"
}
bad() { echo "FAIL $*"; fail=1; }

# Files under results/: every cited one exists, every existing one is cited.
cited=$(grep -oE 'results/[A-Za-z0-9._-]+\.[a-z]+' "$proof" | sort -u)
for f in $cited; do [ -f "$f" ] || bad "missing file: $f"; done
for f in $(git ls-files results/); do
  grep -qxF "$f" <<<"$cited" || bad "not cited in $proof: $f"
done

# Txids: each has a "found in its block" row in the lookup; short forms match a full one.
txids=$(grep -oE '\b[0-9a-f]{64}\b' "$proof" | sort -u)
for t in $txids; do grep -qE "^$t [0-9]+ [0-9]+ yes\$" "$recheck" || bad "txid not looked up: $t"; done
for s in $(grep -oE '`[0-9a-f]{8}`' "$proof" | tr -d '`' | sort -u); do
  [ "$(grep -c "^$s" <<<"$txids")" = 1 ] || bad "short txid without one full match: $s"
done

# Invariants: each has a row, and none marked UNTESTED stands in a Proof column (field 4).
for i in $(ranged <"$proof" | sort -u); do
  grep -qE "^\| $i \|" docs/INVARIANTS.md || bad "invariant without a row: $i"
done
for i in $(awk -F'|' 'NF == 6 {print $4}' "$proof" | ranged | sort -u); do
  ! grep -E "^\| $i \|" docs/INVARIANTS.md | grep -q UNTESTED || bad "UNTESTED given as proof: $i"
done

# Relative links.
for l in $(grep -oE '\]\([^)#]+' "$proof" | cut -c3- | sort -u); do
  [ -e "docs/$l" ] || bad "broken link: $l"
done

[ "$fail" = 0 ] && echo "OK: $(wc -w <<<"$cited") files, $(wc -w <<<"$txids") txids"
exit "$fail"
