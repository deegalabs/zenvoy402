#!/usr/bin/env bash
# Structural checks on the workflows (issue #42). Run from the repository root:
#   bash .github/ci/check-workflows.sh
# Refuses what it cannot read instead of passing it:
# 1. Under .github/workflows only *.yml and *.yaml files; no local actions (action.yml/action.yaml)
#    anywhere under .github, since the actions they use would not be checked.
# 2. In every workflow, `uses` appears only as `uses: ` or `- uses: ` (no quoted key, no flow
#    style, no space before the colon), and every such line is `owner/repo@<40-hex SHA> # vX.Y.Z`.
# 3. In ci.yml, job keys are plain `name:` lines (a trailing comment is allowed) and appear once;
#    `ci-ok` has `if: always()` and a one-line `needs: [...]` listing every other job; every job
#    other than `changes` and `ci-ok` has exactly `needs: changes` (no other dependency: GitHub skips
#    a job whose dependency was skipped, whatever its own gate says), exactly one job-level
#    `if: needs.changes.outputs.<x> == 'true'` (optionally `&& ...` more of the same) on declared
#    outputs of `changes`. No job, `changes` and `ci-ok` included, has a job-level
#    `continue-on-error`.
# Tested by test-check-workflows.sh. A separate workflow file that is pinned but ignores the
# `changes` gate (e.g. a new fuzz.yml on pull_request) is outside what this checks. The check guards
# against accidents, not against its author: a change can edit this script too.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib-workflow.sh
. "$here/lib-workflow.sh"
fail=0
err() { echo "::error::$1"; fail=1; }
list() { printf '%s\n' "$1" | sed 's/^/  /'; }

wf=.github/workflows
ci=$wf/ci.yml
if [ ! -f "$ci" ]; then
  echo "::error::$ci not found (run from the repository root)"
  exit 1
fi

# 1. Files.
other=$({ find "$wf" -type f ! -name '*.yml' ! -name '*.yaml'
          find .github -type f \( -name action.yml -o -name action.yaml \); } | sort)
if [ -n "$other" ]; then
  err "files this check does not read (local actions or non-YAML files under $wf):"
  list "$other"
fi
files=()
while IFS= read -r f; do files+=("$f"); done < <(find "$wf" -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)

# 2. Actions.
oddkey=$(grep -nHE "(^|[^[:alnum:]_-])[\"']?uses[\"']?[[:space:]]*:" "${files[@]}" \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(- )?uses: ' || true)
if [ -n "$oddkey" ]; then
  err "'uses' written in a form this check does not read:"
  list "$oddkey"
fi
unpinned=$(grep -nHE '^[[:space:]]*(- )?uses: ' "${files[@]}" \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(- )?uses: [A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40} # v[0-9][0-9.]*[[:space:]]*$' || true)
if [ -n "$unpinned" ]; then
  err "actions not pinned by full commit SHA with a '# vX.Y.Z' comment:"
  list "$unpinned"
fi

# 3. ci.yml jobs.
oddjob=$(wf_odd_job_lines "$ci")
if [ -n "$oddjob" ]; then
  err "job keys in $ci must be plain 'name:' lines:"
  list "$oddjob"
fi
jobs=$(wf_jobs "$ci")
dups=$(printf '%s\n' "$jobs" | sort | uniq -d)
if [ -n "$dups" ]; then
  err "duplicate job keys in $ci:"
  list "$dups"
fi
jobs=$(printf '%s\n' "$jobs" | awk 'NF && !seen[$0]++')
case " $(printf '%s' "$jobs" | tr '\n' ' ') " in
  *" changes "*" ci-ok "*|*" ci-ok "*" changes "*) ;;
  *) echo "::error::$ci must have the jobs 'changes' and 'ci-ok' as plain job keys"; exit 1 ;;
esac

okblock=$(wf_job_block "$ci" ci-ok)
if [ "$(printf '%s\n' "$okblock" | grep -cE '^    if:' || true)" != 1 ] \
    || ! printf '%s\n' "$okblock" | grep -qE '^    if: always\(\)[[:space:]]*$'; then
  err "ci-ok must have exactly one job-level 'if: always()'"
fi
needs_line=$(printf '%s\n' "$okblock" | grep -E '^    needs:[[:space:]]*\[[^]#]*\][[:space:]]*$' || true)
if [ -z "$needs_line" ] || [ "$(printf '%s\n' "$okblock" | grep -cE '^    needs:' || true)" != 1 ]; then
  echo "::error::ci-ok must have exactly one one-line 'needs: [ ... ]' list"
  exit 1
fi
okneeds=" $(printf '%s' "$needs_line" | sed -E 's/^ *needs:[[:space:]]*//; s/[][,]/ /g' | tr -s ' ') "

declared=" $(wf_job_block "$ci" changes \
  | awk '/^    outputs:[[:space:]]*$/ {o=1; next} o && /^      [a-z_]+:/ {s=$0; sub(/^ +/, "", s); sub(/:.*/, "", s); print s; next} o && /^    [^ ]/ {o=0}' \
  | tr '\n' ' ') "

for j in $jobs; do
  if wf_job_block "$ci" "$j" | grep -qE '^    continue-on-error:'; then
    err "job '$j' must not have a job-level 'continue-on-error'"
  fi
  [ "$j" = ci-ok ] && continue
  case "$okneeds" in
    *" $j "*) ;;
    *) err "job '$j' is missing from ci-ok.needs" ;;
  esac
  [ "$j" = changes ] && continue
  block=$(wf_job_block "$ci" "$j")
  if [ "$(printf '%s\n' "$block" | grep -cE '^    needs:' || true)" != 1 ] \
      || ! printf '%s\n' "$block" | grep -qE '^    needs:[[:space:]]*(changes|\[[[:space:]]*changes[[:space:]]*\])[[:space:]]*$'; then
    err "job '$j' must have exactly 'needs: changes' (no other dependency)"
  fi
  if [ "$(printf '%s\n' "$block" | grep -cE '^    if:' || true)" != 1 ] \
      || ! printf '%s\n' "$block" | grep -qE "$WF_GATE_RE"; then
    err "job '$j' must have exactly one job-level \"if: needs.changes.outputs.<x> == 'true'\" (optionally '&& ...' more)"
  else
    for o in $(wf_job_gate "$ci" "$j"); do
      case "$declared" in
        *" $o "*) ;;
        *) err "job '$j' gates on '$o', which is not an output of 'changes'" ;;
      esac
    done
  fi
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "workflow checks passed: $(printf '%s' "$jobs" | tr '\n' ' ')"
