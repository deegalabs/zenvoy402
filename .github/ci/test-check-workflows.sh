#!/usr/bin/env bash
# Mutation tests for check-workflows.sh (issue #42). Each case builds a .github tree in a temporary
# directory from the frozen fixtures/ci.yml (not the live ci.yml, so adding a job to ci.yml needs no
# edit here), applies one change, runs the check there and compares the exit status and message.
# Run from anywhere: bash .github/ci/test-check-workflows.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fixture=$here/fixtures/ci.yml
fail=0
count=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ci=.github/workflows/ci.yml
pin='actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0'

# <name> <want: pass|fail> <mutation function> [<text the failure must print>]
expect() {
  local name=$1 want=$2 mutate=$3 msg=${4:-} d got
  count=$((count + 1))
  d="$work/$count"
  mkdir -p "$d"
  mkdir -p "$d/.github/workflows"
  cp "$fixture" "$d/.github/workflows/ci.yml"
  (cd "$d" && "$mutate")
  if (cd "$d" && bash "$here/check-workflows.sh" > "$d/log" 2>&1); then got=pass; else got=fail; fi
  if [ "$got" = fail ] && [ -n "$msg" ] && ! grep -qF -- "$msg" "$d/log"; then
    got="fail without '$msg'"
  fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name ($got)"
  else
    echo "FAIL $name: want $want, got $got"
    sed 's/^/       /' "$d/log"
    fail=1
  fi
}

# Replaces one job-level line inside a job block of ci.yml: <job> <ERE for the line> <new line>.
in_job() {
  awk -v job="$1" -v re="$2" -v new="$3" '
    /^  [A-Za-z0-9_-]+:/ {cur = $0; sub(/^  /, "", cur); sub(/:.*/, "", cur)}
    cur == job && $0 ~ re && !done {if (new != "") print new; done = 1; next}
    {print}
  ' "$ci" > "$ci.new" && mv "$ci.new" "$ci"
}
add_job() { printf '%s\n' "$@" >> "$ci"; }

g00() { :; }
g02() { add_job '  fuzz:' '    runs-on: ubuntu-latest' '    steps:' '      - run: "true"'; }
g03() { add_job '  fuzz: # ADR-0025' '    runs-on: ubuntu-latest' '    steps:' '      - run: "true"'; }
g04() { add_job '  "fuzz":' '    runs-on: ubuntu-latest' '    steps:' '      - run: "true"'; }
g05() { add_job '  fuzz: {runs-on: ubuntu-latest, steps: [{run: "true"}]}'; }
g06() { add_job '      - {uses: actions/checkout@v4}'; }
g07() { add_job '      - "uses": actions/checkout@v4'; }
g08() { add_job '      - uses : actions/checkout@v4'; }
g09() { printf '%s\n' 'name: Fuzz' 'on: pull_request' 'jobs:' '  fuzz:' '    runs-on: ubuntu-latest' \
          '    steps:' '      - uses: actions/checkout@v4' > .github/workflows/fuzz.yaml; }
g10() { in_job ci-ok '^    if: always[(][)]' ''; }
g11() { in_job deny '^    if:' "    if: always() || needs.changes.outputs.rust == 'true'"; }
g13() { in_job ci-ok '^    needs:' "    needs:
      - changes
      - test
      - lint
      - sdk
      - deny
      - docker"; }
g14() { in_job ci-ok '^    needs:' '    needs: [changes, test, lint, sdk, deny]'; }
g15() { in_job deny '^    if:' ''; }
g16() { in_job docker '^      - uses: actions/checkout@' '      - uses: actions/checkout@v4'; }
g17() { in_job docker '^      - uses: actions/checkout@' '      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262'; }
g18() { printf '%s\n' 'name: Fuzz' 'on: pull_request' 'jobs:' '  fuzz:' '    runs-on: ubuntu-latest' \
          '    steps:' "      - uses: $pin" > .github/workflows/fuzz.yml; }
g21() { mkdir -p .github/actions/setup
        printf '%s\n' 'name: setup' 'runs:' '  using: composite' '  steps:' \
          '    - uses: actions/checkout@v4' > .github/actions/setup/action.yml; }
g24() { awk '/^jobs:/ {j = 1; print; next} j && /^ / {print "  " $0; next} {print}' "$ci" > "$ci.new" && mv "$ci.new" "$ci"; }
g27() { in_job deny '^    if:' '    if: true # needs.changes.outputs.rust'; }
g28() { in_job deny '^    needs:' '    needs: [changes-x]'; }
undeclared() { in_job deny '^    if:' "    if: needs.changes.outputs.rustt == 'true'"; }
second_if() { in_job deny '^    timeout-minutes:' "    timeout-minutes: 10
    if: always()"; }
extra_need() { in_job deny '^    needs:' '    needs: [changes, test]'; }
job_coe() { in_job deny '^    timeout-minutes:' '    timeout-minutes: 10
    continue-on-error: true'; }
ok_coe() { in_job ci-ok '^    timeout-minutes:' '    timeout-minutes: 5
    continue-on-error: true'; }
dup_job() { add_job '  deny:' '    needs: changes' "    if: needs.changes.outputs.rust == 'true'" \
              '    runs-on: ubuntu-latest' '    steps:' '      - run: "true"'; }
gated_fuzz() { in_job ci-ok '^    needs:' '    needs: [changes, test, lint, sdk, deny, docker, fuzz]'
               add_job '  fuzz: # ADR-0025' '    needs: changes' \
                 "    if: needs.changes.outputs.full == 'true' && needs.changes.outputs.rust == 'true'" \
                 '    runs-on: ubuntu-latest' '    steps:' "      - uses: $pin"; }

expect "G00 unmodified" pass g00
expect "G02 new job without needs, if or ci-ok entry" fail g02 "job 'fuzz' is missing from ci-ok.needs"
expect "G03 the same with a comment after the key" fail g03 "job 'fuzz' is missing from ci-ok.needs"
expect "G04 quoted job key" fail g04 "job keys in"
expect "G05 flow-style job" fail g05 "job keys in"
expect "G06 unpinned action in a flow-style step" fail g06 "'uses' written in a form"
expect "G07 unpinned action with a quoted key" fail g07 "'uses' written in a form"
expect "G08 unpinned action with a space before the colon" fail g08 "'uses' written in a form"
expect "G09 unpinned action in a .yaml workflow" fail g09 "not pinned"
expect "G10 ci-ok without if: always()" fail g10 "ci-ok must have exactly one job-level 'if: always()'"
expect "G11 gate widened with always() ||" fail g11 "job 'deny' must have exactly one job-level"
expect "G13 ci-ok.needs as a multi-line list" fail g13 "one-line 'needs: [ ... ]'"
expect "G14 docker dropped from ci-ok.needs" fail g14 "job 'docker' is missing from ci-ok.needs"
expect "G15 gate removed from deny" fail g15 "job 'deny' must have exactly one job-level"
expect "G16 unpinned checkout" fail g16 "not pinned"
expect "G17 SHA pin without the version comment" fail g17 "not pinned"
expect "G18 pinned separate workflow (outside scope, passes)" pass g18
expect "G21 local composite action" fail g21 "files this check does not read"
expect "G24 jobs indented by 4" fail g24 "must have the jobs 'changes' and 'ci-ok'"
expect "G27 gate only in a comment" fail g27 "job 'deny' must have exactly one job-level"
expect "G28 needs: [changes-x]" fail g28 "job 'deny' must have exactly 'needs: changes'"
expect "gate on an undeclared output" fail undeclared "not an output of 'changes'"
expect "second job-level if:" fail second_if "job 'deny' must have exactly one job-level"
expect "gated job that also needs another job" fail extra_need "job 'deny' must have exactly 'needs: changes'"
expect "job-level continue-on-error" fail job_coe "job 'deny' must not have a job-level 'continue-on-error'"
expect "continue-on-error on ci-ok" fail ok_coe "job 'ci-ok' must not have a job-level 'continue-on-error'"
expect "duplicate job key" fail dup_job "duplicate job keys"
expect "fuzz job that follows the rule" pass gated_fuzz

if [ "$fail" -ne 0 ]; then
  echo "workflow check tests failed"
  exit 1
fi
echo "workflow check tests passed ($count cases)"
