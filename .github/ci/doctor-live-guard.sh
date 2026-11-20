# shellcheck shell=bash
# The precondition of doctor-live.sh (issue #34), sourced by it and by test-doctor-live-guard.sh.
# doctor_live_guard returns only when every one of these holds, and otherwise prints why and
# exits 2 (an environment variable alone is not enough):
# - GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted;
# - it runs as the runner's own account `runner`, not as root;
# - that account has passwordless sudo (`sudo -n true`);
# - GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT and GITHUB_JOB are all set, and
#   "$RUNNER_TEMP/doctor-live.marker" is a regular file (not a link) owned by that account whose
#   only line is "<GITHUB_RUN_ID>.<GITHUB_RUN_ATTEMPT>.<GITHUB_JOB>", written by the job's step
#   just before the script.
# It guards against running the script by accident, not against someone who already has sudo.

doctor_live_refuse() {
  echo "refusing: $1. doctor-live.sh changes the host (accounts, /usr/local/bin, sudoers," \
    "fs.suid_dumpable) and runs only in its CI job" >&2
  exit 2
}

doctor_live_guard() {
  local marker want
  [ "${GITHUB_ACTIONS:-}" = true ] || doctor_live_refuse "GITHUB_ACTIONS is not true"
  [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || doctor_live_refuse "not a GitHub-hosted runner"
  [ "$(id -u)" != 0 ] || doctor_live_refuse "running as root; run as the runner's account"
  [ "$(id -un)" = runner ] || doctor_live_refuse "not running as the runner's account 'runner'"
  sudo -n true 2>/dev/null || doctor_live_refuse "no passwordless sudo"
  [ -n "${GITHUB_RUN_ID:-}" ] && [ -n "${GITHUB_RUN_ATTEMPT:-}" ] && [ -n "${GITHUB_JOB:-}" ] \
    || doctor_live_refuse "GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT or GITHUB_JOB is empty"
  [ -n "${RUNNER_TEMP:-}" ] && [ -d "$RUNNER_TEMP" ] || doctor_live_refuse "RUNNER_TEMP is not a directory"
  marker=$RUNNER_TEMP/doctor-live.marker
  want="$GITHUB_RUN_ID.$GITHUB_RUN_ATTEMPT.$GITHUB_JOB"
  [ -f "$marker" ] && [ ! -L "$marker" ] && [ -O "$marker" ] \
    || doctor_live_refuse "no marker file owned by this account at $marker"
  [ "$(cat "$marker")" = "$want" ] && [ "$(wc -l <"$marker")" = 1 ] \
    || doctor_live_refuse "the marker does not name this run, attempt and job"
}
