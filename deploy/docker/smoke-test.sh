#!/usr/bin/env bash
# CI smoke test for the container deployment (issue #14). Needs Docker and network access to
# testnet lightwalletd. The passphrase is piped here only because CI has no human; operators
# type it into the TTY (see compose.yaml).
set -euo pipefail
cd "$(dirname "$0")/../.."
bash deploy/docker/lint.sh
LOGF=$(mktemp)
ERRF=$(mktemp)
C="docker compose -f deploy/docker/compose.yaml"
PASS="ci smoke passphrase $(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
DATA_VOL=zenvoy402_zenvoy-data
fail() { echo "FAIL  $*"; $C logs --no-color 2>/dev/null | tail -30; exit 1; }
pass() { echo "PASS  $*"; }
cleanup() { docker rm -f zenvoyd-smoke >/dev/null 2>&1 || true; $C --profile agent down -v >/dev/null 2>&1 || true; }
trap 'cleanup; rm -f "$LOGF" "$ERRF"' EXIT

[ "$(docker inspect zenvoyd-local:dev --format '{{.Config.User}}')" = "10499:10499" ] \
  && pass "image runs as 10499:10499 (non-root)" || fail "image user"

printf '%s\n%s\n' "$PASS" "$PASS" | $C --profile operator run -T --name operator-smoke operator init >/dev/null
[ "$(docker inspect operator-smoke --format '{{.HostConfig.LogConfig.Type}}')" = none ] \
  && pass "operator container (init/backup) has log driver none" || fail "operator container is logged"
docker rm -f operator-smoke >/dev/null
pass "keystore created in the data volume"

# ZV-A14-3: backup refuses in the daemon's container (its log driver records the terminal)
# unless the operator acknowledges it, and refuses before asking for the passphrase. `script`
# gives it a pseudo-terminal, as a human at a terminal would have. The check needs no secret:
# the refusal comes before the passphrase prompt.
BK=$(script -qec "$C run --rm zenvoyd backup" /dev/null </dev/null 2>&1 || true)
echo "$BK" | grep -q "inside a container" \
  && pass "backup is refused in a container without --allow-container" || fail "backup was not refused in the container: $BK"
echo "$BK" | grep -q "Keystore passphrase" && fail "backup asked for the passphrase before refusing" || true
# The operator service has log driver none, so it may print the words with the flag (the
# passphrase goes in on the pseudo-terminal). The container must have exited 0 and carry no log
# driver; its output cannot be read back with `docker logs` by design.
printf '%s\n' "$PASS" | script -qec "$C --profile operator run --name backup-smoke operator backup --allow-container" /dev/null >/dev/null 2>&1 || true
[ "$(docker inspect backup-smoke --format '{{.HostConfig.LogConfig.Type}}' 2>/dev/null)" = none ] \
  && pass "backup --allow-container ran in a container with log driver none" || fail "operator backup container is logged"
[ "$(docker inspect backup-smoke --format '{{.State.ExitCode}}' 2>/dev/null)" = 0 ] \
  && pass "backup --allow-container succeeded in the operator container" || fail "operator backup did not succeed"
docker rm -f backup-smoke >/dev/null 2>&1 || true

BUSYBOX=busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
docker pull -q "$BUSYBOX" >/dev/null
echo "socket dir: $(docker run --rm -v zenvoy402_zenvoy-sock:/s "$BUSYBOX" stat -c '%a %u:%g' /s)  data dir: $(docker run --rm -v "$DATA_VOL":/d "$BUSYBOX" stat -c '%a %u:%g' /d)"
[ "$(docker run --rm -v zenvoy402_zenvoy-sock:/s "$BUSYBOX" stat -c '%a %u:%g' /s)" = "2750 10499:10500" ] \
  && pass "socket directory is setgid 2750, owner 10499, group 10500" || fail "socket directory mode or owner"

printf '%s\n' "$PASS" | $C run -T --rm --name zenvoyd-smoke zenvoyd > "$LOGF" 2>&1 &
out=""
ok=""
for _ in $(seq 1 90); do
  if out=$($C --profile agent run --rm -T agent status 2>"$ERRF") && echo "$out" | grep -q '"ok": *true'; then ok=1; break; fi
  sleep 2
done
[ -n "$ok" ] && pass "agent container reaches the daemon over the shared socket" || {
  echo "--- last agent stdout: ${out:-<none>}"; echo "--- last agent stderr:"; cat "$ERRF"
  echo "--- socket: $(docker run --rm -v zenvoy402_zenvoy-sock:/s "$BUSYBOX" ls -ln /s 2>&1)"
  echo "--- daemon output:"; cat "$LOGF"; fail "agent status"; }

[ "$(docker inspect zenvoyd-smoke --format '{{.HostConfig.ReadonlyRootfs}}')" = "true" ] && pass "read-only root filesystem" || fail "rootfs writable"
docker inspect zenvoyd-smoke --format '{{json .HostConfig.CapDrop}}' | grep -q ALL && pass "all capabilities dropped" || fail "capabilities"
docker inspect zenvoyd-smoke --format '{{json .Config.Env}} {{json .Args}}' | grep -qF "$PASS" && fail "passphrase in env/args" || pass "passphrase not in container env or args"

BAD=$(docker run --rm -v "$DATA_VOL":/data "$BUSYBOX" find /data -mindepth 1 -perm /0077)
[ -z "$BAD" ] && pass "every file in the data volume is owner-only" || fail "group/world bits: $BAD"
BADGRP=$(docker run --rm -v "$DATA_VOL":/data "$BUSYBOX" find /data -mindepth 1 -group 10500)
[ -z "$BADGRP" ] && pass "no file in the data volume belongs to the agents group" || fail "agents group owns: $BADGRP"
docker run --rm --user 10001:10500 -v "$DATA_VOL":/data "$BUSYBOX" ls /data/testnet >/dev/null 2>&1 \
  && fail "agent uid can list the data dir" || pass "agent uid cannot list the data dir even when mounted"

[ "$(docker inspect zenvoyd-smoke --format '{{.HostConfig.LogConfig.Config}}')" != "map[]" ] && pass "daemon logs are size-limited" || fail "daemon log rotation"
docker logs zenvoyd-smoke 2>&1 | grep -qF "$PASS" && fail "passphrase in container logs" || pass "passphrase read from stdin is not logged (the TTY echo path is not tested)"

docker kill --signal=SIGUSR1 zenvoyd-smoke >/dev/null
sleep 2
$C --profile agent run --rm -T agent status | grep -q '"paused": *true' && pass "SIGUSR1 engages the kill switch" || fail "kill switch"
echo "smoke test passed"
