#!/usr/bin/env bash
# CI smoke test for the container deployment (issue #14). Needs Docker and network access to
# testnet lightwalletd. The passphrase is piped here only because CI has no human; operators
# type it into the TTY (see compose.yaml).
set -euo pipefail
cd "$(dirname "$0")/../.."
C="docker compose -f deploy/docker/compose.yaml"
PASS="ci smoke passphrase $(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
DATA_VOL=zenvoy402_zenvoy-data
fail() { echo "FAIL  $*"; $C logs --no-color 2>/dev/null | tail -30; exit 1; }
pass() { echo "PASS  $*"; }
cleanup() { docker rm -f zenvoyd-smoke >/dev/null 2>&1 || true; $C --profile agent down -v >/dev/null 2>&1 || true; }
trap cleanup EXIT

[ "$(docker inspect zenvoy402/zenvoyd:local --format '{{.Config.User}}')" = "65532:10500" ] \
  && pass "image runs as 65532:10500 (non-root)" || fail "image user"

printf '%s\n%s\n' "$PASS" "$PASS" | $C run -T --rm zenvoyd init >/dev/null
pass "keystore created in the data volume"

printf '%s\n' "$PASS" | $C run -T --rm --name zenvoyd-smoke zenvoyd > /tmp/zenvoyd-smoke.log 2>&1 &
ok=""
for _ in $(seq 1 90); do
  if out=$($C --profile agent run --rm -T agent status 2>/dev/null) && echo "$out" | grep -q '"ok": *true'; then ok=1; break; fi
  sleep 2
done
[ -n "$ok" ] && pass "agent container reaches the daemon over the shared socket" || { cat /tmp/zenvoyd-smoke.log; fail "agent status"; }

[ "$(docker inspect zenvoyd-smoke --format '{{.HostConfig.ReadonlyRootfs}}')" = "true" ] && pass "read-only root filesystem" || fail "rootfs writable"
docker inspect zenvoyd-smoke --format '{{json .HostConfig.CapDrop}}' | grep -q ALL && pass "all capabilities dropped" || fail "capabilities"
docker inspect zenvoyd-smoke --format '{{json .Config.Env}} {{json .Args}}' | grep -qF "$PASS" && fail "passphrase in env/args" || pass "passphrase not in container env or args"

docker pull -q busybox:1.36 >/dev/null
BAD=$(docker run --rm -v "$DATA_VOL":/data busybox:1.36 find /data -mindepth 1 -perm /0077)
[ -z "$BAD" ] && pass "every file in the data volume is owner-only" || fail "group/world bits: $BAD"
docker run --rm --user 10001:10500 -v "$DATA_VOL":/data busybox:1.36 ls /data/testnet >/dev/null 2>&1 \
  && fail "agent uid can list the data dir" || pass "agent uid cannot list the data dir even when mounted"

docker kill --signal=SIGUSR1 zenvoyd-smoke >/dev/null
sleep 2
$C --profile agent run --rm -T agent status | grep -q '"paused": *true' && pass "SIGUSR1 engages the kill switch" || fail "kill switch"
echo "smoke test passed"
