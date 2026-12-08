#!/usr/bin/env bash
# Tests for doctor-live-guard.sh (issue #34). Each case sources the guard in a subshell with `id`
# and `sudo` replaced by functions and a temporary RUNNER_TEMP, and expects it either to return
# (pass) or to exit 2 with a named reason. Nothing here calls the real sudo or changes the host.
# Not covered: a marker owned by another account (creating one needs root).
# Run from anywhere: bash .github/ci/test-doctor-live-guard.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
count=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Defaults of a valid run; each case changes one thing.
reset() {
  STUB_UID=1001 STUB_USER=runner STUB_SUDO=ok
  ENV_GA=true ENV_RE=github-hosted ENV_ID=44710543166 ENV_ATT=1 ENV_JOB=doctor-live
  temp="$work/t$count"
  rm -rf "$temp"
  mkdir -p "$temp"
  ENV_TEMP=$temp
  printf '%s\n' "$ENV_ID.$ENV_ATT.$ENV_JOB" >"$temp/doctor-live.marker"
}

# <name> <want: pass|fail> [<text the refusal must print>]
expect() {
  local name=$1 want=$2 msg=${3:-} got rc=0
  (
    id() { case "$1" in -u) echo "$STUB_UID" ;; -un) echo "$STUB_USER" ;; *) return 1 ;; esac; }
    sudo() { [ "$STUB_SUDO" = ok ]; }
    unset GITHUB_ACTIONS RUNNER_ENVIRONMENT GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_JOB RUNNER_TEMP
    [ "$ENV_GA" = - ] || export GITHUB_ACTIONS=$ENV_GA
    [ "$ENV_RE" = - ] || export RUNNER_ENVIRONMENT=$ENV_RE
    [ "$ENV_ID" = - ] || export GITHUB_RUN_ID=$ENV_ID
    [ "$ENV_ATT" = - ] || export GITHUB_RUN_ATTEMPT=$ENV_ATT
    [ "$ENV_JOB" = - ] || export GITHUB_JOB=$ENV_JOB
    [ "$ENV_TEMP" = - ] || export RUNNER_TEMP=$ENV_TEMP
    # shellcheck source=doctor-live-guard.sh
    . "$here/doctor-live-guard.sh"
    doctor_live_guard
    echo "GUARD PASSED"
  ) >"$work/log.$count" 2>&1 || rc=$?
  if [ "$rc" = 0 ] && grep -q '^GUARD PASSED$' "$work/log.$count"; then
    got=pass
  elif [ "$rc" = 2 ]; then
    got=fail
  else
    got="exit $rc"
  fi
  if [ "$got" = "$want" ] && { [ -z "$msg" ] || grep -qF -- "$msg" "$work/log.$count"; }; then
    echo "ok   $name ($got)"
  else
    echo "FAIL $name: want $want${msg:+ with '$msg'}, got $got"
    sed 's/^/       /' "$work/log.$count"
    fail=1
  fi
  count=$((count + 1))
}

reset; expect "valid run" pass
reset; ENV_GA=-; expect "no GITHUB_ACTIONS" fail "GITHUB_ACTIONS is not true"
reset; ENV_GA=false; expect "GITHUB_ACTIONS=false" fail "GITHUB_ACTIONS is not true"
reset; ENV_RE=-; expect "no RUNNER_ENVIRONMENT" fail "not a GitHub-hosted runner"
reset; ENV_RE=self-hosted; expect "self-hosted runner" fail "not a GitHub-hosted runner"
reset; STUB_UID=0; expect "root named runner" fail "running as root"
reset; STUB_USER=stub-user; expect "another account with every variable forged" fail "not running as the runner's account"
reset; STUB_SUDO=no; expect "no passwordless sudo" fail "no passwordless sudo"
reset; ENV_ID=-; expect "no run id" fail "is empty"
reset; ENV_ATT=-; expect "no run attempt" fail "is empty"
reset; ENV_JOB=-; expect "no job" fail "is empty"
reset; ENV_ID=- ENV_ATT=- ENV_JOB=-; printf '..\n' >"$temp/doctor-live.marker"
expect "all three ids empty and a marker of '..'" fail "is empty"
reset; ENV_TEMP=-; expect "no RUNNER_TEMP" fail "RUNNER_TEMP is not a directory"
reset; ENV_TEMP=$work/missing-dir; expect "RUNNER_TEMP missing" fail "RUNNER_TEMP is not a directory"
reset; rm "$temp/doctor-live.marker"; expect "no marker" fail "no marker file"
reset; mv "$temp/doctor-live.marker" "$temp/real"; ln -s real "$temp/doctor-live.marker"
expect "marker is a symlink to a correct file" fail "no marker file"
reset; rm "$temp/doctor-live.marker"; mkdir "$temp/doctor-live.marker"
expect "marker is a directory" fail "no marker file"
reset; printf '%s\n' "$ENV_ID.2.$ENV_JOB" >"$temp/doctor-live.marker"
expect "marker of another attempt" fail "does not name this run"
reset; printf '%s\n' "$ENV_ID.$ENV_ATT.test" >"$temp/doctor-live.marker"
expect "marker of another job" fail "does not name this run"
reset; printf '%s\n%s\n' "$ENV_ID.$ENV_ATT.$ENV_JOB" extra >"$temp/doctor-live.marker"
expect "marker with a second line" fail "does not name this run"
reset; printf '%s' "$ENV_ID.$ENV_ATT.$ENV_JOB" >"$temp/doctor-live.marker"
expect "marker without its newline" fail "does not name this run"
reset; : >"$temp/doctor-live.marker"; expect "empty marker" fail "does not name this run"

if [ "$fail" -ne 0 ]; then
  echo "doctor-live guard tests FAILED"
  exit 1
fi
echo "doctor-live guard tests passed ($count cases)"
