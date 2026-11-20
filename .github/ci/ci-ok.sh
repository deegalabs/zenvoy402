#!/usr/bin/env bash
# The `ci-ok` decision (issue #42). Run from the repository root with NEEDS_JSON set to
# `${{ toJSON(needs) }}`. Fails unless `changes` succeeded and every other job ended exactly as its
# gate in ci.yml says: `success` when all the `changes` outputs it names are 'true', `skipped`
# otherwise. The gates are read from ci.yml itself (lib-workflow.sh), so a new job needs no extra
# line here; check-workflows.sh makes sure every job has such a gate and is in ci-ok.needs.
# Tested by test-ci-ok.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib-workflow.sh
. "$here/lib-workflow.sh"
ci=.github/workflows/ci.yml
bad() { echo "::error::$1"; exit 1; }

[ -n "${NEEDS_JSON:-}" ] || bad "NEEDS_JSON is empty"
command -v jq >/dev/null || bad "jq not found"
jq -e 'type == "object" and length > 0' <<<"$NEEDS_JSON" >/dev/null || bad "NEEDS_JSON is not a non-empty object"
[ -f "$ci" ] || bad "$ci not found"

result() { jq -r --arg j "$1" '.[$j].result // "missing"' <<<"$NEEDS_JSON"; }
output() { jq -r --arg o "$1" '.changes.outputs[$o] // "missing" | tostring' <<<"$NEEDS_JSON"; }

r=$(result changes)
[ "$r" = success ] || bad "changes ended with '$r'"
echo "ok   changes: success"

for j in $(wf_jobs "$ci"); do
  [ "$j" = ci-ok ] && continue
  [ "$(result "$j")" != missing ] || bad "job '$j' is not in ci-ok.needs"
done

while IFS= read -r j; do
  [ "$j" = changes ] && continue
  gate=$(wf_job_gate "$ci" "$j")
  [ -n "$gate" ] || bad "job '$j' has no gate on the changes outputs in $ci"
  run=true
  for o in $gate; do
    v=$(output "$o")
    case "$v" in
      true) ;;
      false) run=false ;;
      *) bad "changes output '$o' is '$v', not true or false" ;;
    esac
  done
  want=skipped
  [ "$run" = true ] && want=success
  r=$(result "$j")
  [ "$r" = "$want" ] || bad "job '$j' ended with '$r', expected '$want' (gate: $(printf '%s' "$gate" | tr '\n' ' '))"
  echo "ok   $j: $r"
done < <(jq -r 'keys[]' <<<"$NEEDS_JSON")
echo "ci-ok: every job ended as its gate requires"
