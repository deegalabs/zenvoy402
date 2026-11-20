#!/usr/bin/env bash
# doctor-live, phase 1 (daemon stopped): `zenvoyd doctor` on a real Linux host (issue #34,
# ADR-0028). CI ONLY: it creates accounts, installs the binary under /usr/local/bin, writes
# /etc/sudoers.d and changes fs.suid_dumpable on the runner, all through sudo.
#
# Usage (from the repository root, after `cargo build -p zenvoyd --locked`), only from the
# `doctor-live` job of .github/workflows/ci.yml, which creates the marker first:
#   bash .github/ci/doctor-live.sh <out-dir>
#
# It refuses to run unless every one of these holds (an environment variable alone is not enough):
# - GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted;
# - it runs as the runner's own account `runner`, not as root;
# - that account has passwordless sudo (`sudo -n true`);
# - "$RUNNER_TEMP/doctor-live.marker" is a regular file (not a link) owned by that account whose
#   only line is "<GITHUB_RUN_ID>.<GITHUB_RUN_ATTEMPT>.<GITHUB_JOB>", written by the job's step
#   just before this script.
#
# Steps:
# 1. Root-only probe engine test (supplementary group allowed, 0600 denied, no group denied).
# 2. A reference deployment without the unit: service account `zenvoy`, agents group
#    `zenvoy-agents`, agent `zvdoctorci` (not the demo's `agent`), root-owned binary, 0700 data
#    dir, `init` with a throwaway testnet passphrase.
# 3. Baseline doctor run; PLAT-02 must PASS; on ubuntu-24.04 ACCT-05 must PASS.
# 4. The raw sudo answer and version are recorded for the sudo vectors (the ubuntu-26.04 leg is
#    where the sudo-rs text, if that image uses sudo-rs, is read).
# 5. Mutation: a sudoers rule for the agent. On ubuntu-24.04 the set of checks that changed must
#    be exactly ACCT-05 (PASS -> FAIL).
# 6. With fs.suid_dumpable=1 no probe child is created and every probe check is NOT CHECKED with
#    the precondition's reason code.
# The sudoers rule and fs.suid_dumpable are restored by an EXIT trap whatever happens; the rule
# is checked with visudo before it is installed, so a bad file never breaks sudo for the cleanup.
# Every doctor transcript lands in <out-dir> for the artifact. Phase 2 (daemon started through
# unlock-service), the unit and the other mutations come later.
set -euo pipefail

out=${1:?usage: doctor-live.sh <out-dir>}

refuse() {
  echo "refusing: $1. doctor-live.sh changes the host (accounts, /usr/local/bin, sudoers," \
    "fs.suid_dumpable) and runs only in its CI job" >&2
  exit 2
}
[ "${GITHUB_ACTIONS:-}" = true ] || refuse "GITHUB_ACTIONS is not true"
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || refuse "not a GitHub-hosted runner"
[ "$(id -u)" != 0 ] || refuse "running as root; run as the runner's account"
[ "$(id -un)" = runner ] || refuse "not running as the runner's account 'runner'"
sudo -n true 2>/dev/null || refuse "no passwordless sudo"
[ -n "${RUNNER_TEMP:-}" ] && [ -d "$RUNNER_TEMP" ] || refuse "RUNNER_TEMP is not a directory"
marker=$RUNNER_TEMP/doctor-live.marker
want="${GITHUB_RUN_ID:-}.${GITHUB_RUN_ATTEMPT:-}.${GITHUB_JOB:-}"
[ -f "$marker" ] && [ ! -L "$marker" ] && [ -O "$marker" ] \
  || refuse "no marker file owned by this account at $marker"
[ "$(cat "$marker")" = "$want" ] && [ "$(wc -l <"$marker")" = 1 ] \
  || refuse "the marker does not name this run, attempt and job"

mkdir -p "$out"
# shellcheck disable=SC1091
version_id=$(. /etc/os-release && echo "$VERSION_ID")
bin=target/debug/zenvoyd
zv=/usr/local/bin/zenvoyd
dir=/var/lib/zenvoy/testnet
sock=/run/zenvoy/zenvoyd.sock
agent=zvdoctorci
rule=/etc/sudoers.d/90-doctor-live-$agent
fail=0
err() { echo "::error::$1"; fail=1; }

status_of() { jq -r --arg id "$2" '.checks[] | select(.id == $id) | .status' "$1"; }
code_of() { jq -r --arg id "$2" '.checks[] | select(.id == $id) | .reason_code' "$1"; }
statuses() { jq -r '.checks[] | "\(.id) \(.status)"' "$1" | sort; }

run_doctor() { # <name>: JSON and human transcripts plus the exit code
  local name=$1 rc=0
  sudo "$zv" --dir "$dir" --socket "$sock" doctor --no-unit --agents-group zenvoy-agents \
    --service-user zenvoy --operator-user runner --json >"$out/$name.json" || rc=$?
  echo "$rc" >"$out/$name.exit"
  sudo "$zv" --dir "$dir" --socket "$sock" doctor --no-unit --agents-group zenvoy-agents \
    --service-user zenvoy --operator-user runner >"$out/$name.txt" || true
  echo "== doctor $name (exit $rc)"
  cat "$out/$name.txt"
}

# Undo the host changes this script makes, whatever happens.
orig_dumpable=$(cat /proc/sys/fs/suid_dumpable)
cleanup() {
  set +e
  sudo rm -f "$rule"
  if sudo test -e "$rule"; then
    echo "::error::cleanup could not remove $rule"
  fi
  sudo sysctl -q -w "fs.suid_dumpable=$orig_dumpable"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
echo "fs.suid_dumpable on this runner: $orig_dumpable" | tee "$out/suid-dumpable.txt"

# 1. Root-only engine test (production entry: the precondition is read first).
testbin=$(cargo test -p zenvoyd --locked --no-run --message-format=json 2>/dev/null \
  | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true
                  and .target.name == "zenvoyd" and (.target.kind | index("bin")))
           | .executable' | head -n1)
[ -x "$testbin" ] || { echo "::error::zenvoyd unit-test binary not found"; exit 1; }
sudo env ZENVOYD_BIN="$PWD/$bin" "$testbin" --ignored --exact \
  doctor::probe::tests::root_probe_engine_sees_supplementary_groups_and_denials \
  | tee "$out/root-engine-test.txt"

# 2. Reference deployment (no unit yet).
sudo useradd --system --user-group --home-dir /var/lib/zenvoy --no-create-home \
  --shell /usr/sbin/nologin zenvoy
sudo groupadd --system zenvoy-agents
sudo useradd --create-home --groups zenvoy-agents --shell /bin/bash "$agent"
sudo install -o root -g root -m 0755 "$bin" "$zv"
sudo install -d -o zenvoy -g zenvoy -m 0700 /var/lib/zenvoy "$dir"
# A throwaway passphrase for a testnet keystore that is deleted with the runner.
printf '%s\n%s\n' doctor-live-ci-only doctor-live-ci-only \
  | sudo -u zenvoy "$zv" --dir "$dir" init >"$out/init.txt" 2>&1

# 3. Baseline.
run_doctor baseline
[ "$(status_of "$out/baseline.json" PLAT-02)" = pass ] \
  || err "PLAT-02 is not PASS on a native runner: $(code_of "$out/baseline.json" PLAT-02)"
if [ "$version_id" = 24.04 ] && [ "$(status_of "$out/baseline.json" ACCT-05)" != pass ]; then
  err "ACCT-05 is not PASS for a new account on ubuntu-24.04: $(code_of "$out/baseline.json" ACCT-05)"
fi

# 4. The raw sudo answer for the vectors.
rc=0
sudo env -i LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/sudo -n -l -U "$agent" \
  >"$out/sudo-agent.out" 2>"$out/sudo-agent.err" </dev/null || rc=$?
echo "$rc" >"$out/sudo-agent.exit"
{ /usr/bin/sudo --version 2>&1 | head -n1; readlink -f /usr/bin/sudo; } >"$out/sudo-version.txt"
echo "== sudo -n -l -U $agent (exit $rc)"; od -c "$out/sudo-agent.out"; od -c "$out/sudo-agent.err"

# 5. Mutation: a sudoers rule for the agent, checked before it reaches /etc/sudoers.d.
staged=$(mktemp)
echo "$agent ALL=(ALL) NOPASSWD: ALL" >"$staged"
sudo visudo -cf "$staged"
sudo install -o root -g root -m 0440 "$staged" "$rule"
rm -f "$staged"
run_doctor sudo-rule
sudo rm -f "$rule"
changed=$(diff <(statuses "$out/baseline.json") <(statuses "$out/sudo-rule.json") \
  | sed -n 's/^> //p' | tr '\n' ' ' | sed 's/ $//' || true)
echo "== changed with a sudoers rule: ${changed:-none}"
echo "$changed" >"$out/sudo-rule.changed"
if [ "$version_id" = 24.04 ] && [ "$changed" != "ACCT-05 fail" ]; then
  err "a sudoers rule for the agent changed [${changed:-nothing}], expected exactly [ACCT-05 fail]"
fi

# 6. With fs.suid_dumpable=1 no probe child is created and every probe check is NOT CHECKED
#    with the precondition's reason code.
sudo sysctl -q -w fs.suid_dumpable=1
run_doctor refused-precondition
sudo sysctl -q -w "fs.suid_dumpable=$orig_dumpable"
bad=$(jq -r '.checks[] | select(.id | test("^(PROBE-0[12]|ACCT-0[89]|ACCT-1[01]|OPER-03|FILE-05|SOCK-02)$"))
             | select(.reason_code != "precondition_suid_dumpable") | .id' "$out/refused-precondition.json")
[ -z "$bad" ] || err "with fs.suid_dumpable=1 these probe checks did not report the precondition: $bad"

exit "$fail"
