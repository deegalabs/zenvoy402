#!/usr/bin/env bash
# Static checks of the Compose deployment (ADR-0020). Needs the docker CLI with the compose plugin
# and jq; it does not need a running Docker daemon and builds nothing. CI runs it before the smoke test.
set -euo pipefail
cd "$(dirname "$0")/../.."
FILE=deploy/docker/compose.yaml
bad=0
fail() { echo "FAIL  $*"; bad=1; }
pass() { echo "PASS  $*"; }

CFG=$(docker compose -f "$FILE" --profile '*' config --format json)
j() { echo "$CFG" | jq -r "$1"; }

# Every service: image never fetched from a registry (ZV-A14-2), hardened, bounded, logs rotated or off.
for s in $(j '.services|keys[]'); do
  img=$(j ".services.\"$s\".image")
  case "$img" in */*|*.*/*) fail "$s: image '$img' names a registry namespace";; esac
  pp=$(j ".services.\"$s\".pull_policy")
  case "$pp" in build|never) ;; *) fail "$s: pull_policy is '$pp', must be build or never";; esac
  [ "$(j ".services.\"$s\".read_only")" = true ] || fail "$s: rootfs not read-only"
  j ".services.\"$s\".cap_drop[]?" | grep -qx ALL || fail "$s: capabilities not dropped"
  j ".services.\"$s\".security_opt[]?" | grep -qx 'no-new-privileges:true' || fail "$s: no-new-privileges missing"
  [ "$(j ".services.\"$s\".mem_limit // \"\"")" != "" ] || fail "$s: no mem_limit"
  [ "$(j ".services.\"$s\".pids_limit // \"\"")" != "" ] || fail "$s: no pids_limit"
  # No swap beyond the memory limit: a swapped page could carry the seed to disk (ADR-0024).
  [ "$(j ".services.\"$s\".memswap_limit // \"\"")" = "$(j ".services.\"$s\".mem_limit // \"x\"")" ] || fail "$s: memswap_limit differs from mem_limit"
  drv=$(j ".services.\"$s\".logging.driver // \"\"")
  case "$drv" in
    none) ;;
    local) [ "$(j ".services.\"$s\".logging.options.\"max-size\" // \"\"")" != "" ] || fail "$s: log driver without max-size"
           [ "$(j ".services.\"$s\".logging.options.\"max-file\" // \"\"")" != "" ] || fail "$s: log driver without max-file" ;;
    *) fail "$s: log driver '$drv' (use local with max-size, or none)" ;;
  esac
  # Keys that give a service more than the hardening anchor allows (ZV-B6-2).
  for key in privileged cap_add pid ipc volumes_from devices userns_mode; do
    [ "$(j ".services.\"$s\" | has(\"$key\")")" = false ] || fail "$s: forbidden key '$key'"
  done
  case "$(j ".services.\"$s\".network_mode // \"\"")" in service:*|container:*|host) fail "$s: shares or opens a network";; esac
  # No bind mounts and no Docker socket anywhere (RT2-M9, ZV-A14-1).
  [ "$(j "[.services.\"$s\".volumes[]? | select(.type != \"volume\")] | length")" = 0 ] || fail "$s: a mount is not a named volume"
  j ".services.\"$s\".volumes[]?.source // empty" | grep -q docker.sock && fail "$s: mounts the Docker socket"
done
# A named volume must not be a bind in disguise (ZV-B6-2, RT2-M9).
[ "$(j '[.volumes[]? | select(.driver_opts != null)] | length')" = 0 ] || fail "a named volume sets driver_opts (bind in disguise)"
# Memory limits (ADR-0008, ADR-0024). Unlocking the keystore allocates scrypt's 2^(N+10) bytes for work
# factor N, and unlock accepts N up to MAX_UNLOCK_WORK_FACTOR, so a limit
# below 2^(N+10) + 512 MiB (2.5 GiB at N = 21) would OOM-kill the daemon at unlock. The ceiling keeps
# the limit meaningful.
N=$(grep -oE 'MAX_UNLOCK_WORK_FACTOR: u8 = [0-9]+' crates/zenvoy-keystore/src/lib.rs | grep -oE '[0-9]+$' || true)
if [ -n "$N" ]; then NEED=$(( (1 << (N + 10)) + 536870912 ))
else fail "cannot read MAX_UNLOCK_WORK_FACTOR from crates/zenvoy-keystore/src/lib.rs"; NEED=4294967297; fi
CEIL=4294967296
in_range() { [ "$1" -ge "$NEED" ] && [ "$1" -le "$CEIL" ]; } 2>/dev/null
for s in zenvoyd operator; do
  m=$(j ".services.$s.mem_limit")
  in_range "$m" && pass "$s memory limit $m is within $NEED..$CEIL bytes (unlock at work factor $N)" \
    || fail "$s mem_limit '$m' is outside $NEED..$CEIL (scrypt at work factor $N plus 512 MiB, up to 4 GiB)"
done
# The image writes JSON logs: the entrypoint passes --log-json (ADR-0020).
grep -E '^ENTRYPOINT ' deploy/docker/Dockerfile | grep -q -- '"--log-json"' \
  && pass "image entrypoint passes --log-json" || fail "Dockerfile: ENTRYPOINT lacks --log-json"
# The systemd unit bounds memory, swap and tasks; its MemoryMax is in the same range and equals the
# Compose daemon limit (ADR-0024).
UNIT=deploy/systemd/zenvoyd.service
[ "$(grep -c '^MemoryMax=' "$UNIT")" = 1 ] || fail "$UNIT: MemoryMax= must appear exactly once"
UMAX=""
[ "$(grep -c '^MemoryMax=' "$UNIT")" = 1 ] && UMAX=$(sed -nE 's/^MemoryMax=([0-9]+)([KMG])$/\1 \2/p' "$UNIT")
UBYTES=""
case "$UMAX" in
  *" K") UBYTES=$(( ${UMAX% *} * 1024 ));;
  *" M") UBYTES=$(( ${UMAX% *} * 1048576 ));;
  *" G") UBYTES=$(( ${UMAX% *} * 1073741824 ));;
esac
[ -n "$UBYTES" ] && in_range "$UBYTES" && [ "$UBYTES" = "$(j '.services.zenvoyd.mem_limit')" ] \
  && pass "systemd MemoryMax ($UBYTES bytes) is in range and equals the Compose daemon limit" \
  || fail "$UNIT: MemoryMax '$UMAX' missing, outside $NEED..$CEIL, or different from the Compose daemon mem_limit"
# The daemon's compile-time memory check (16 agent answers at the largest --max-response-bytes plus
# a reserve, #122) assumes this limit: ipc::DEPLOYMENT_MEMORY_BYTES must equal the unit's MemoryMax.
DGIB=$(grep -oE 'DEPLOYMENT_MEMORY_BYTES: u64 = [0-9]+ \* GIB;' crates/zenvoyd/src/ipc.rs | grep -oE '= [0-9]+' | grep -oE '[0-9]+' || true)
[ -n "$DGIB" ] && [ -n "$UBYTES" ] && [ "$(( DGIB * 1073741824 ))" = "$UBYTES" ] \
  && pass "ipc::DEPLOYMENT_MEMORY_BYTES ($DGIB GiB) equals the unit's MemoryMax" \
  || fail "crates/zenvoyd/src/ipc.rs: DEPLOYMENT_MEMORY_BYTES '${DGIB:-unreadable}' GiB differs from the unit's MemoryMax '$UMAX'"
grep -qx 'MemorySwapMax=0' "$UNIT" && grep -qE '^TasksMax=[0-9]+$' "$UNIT" \
  && pass "systemd unit sets MemorySwapMax=0 and TasksMax" || fail "$UNIT: MemorySwapMax=0 or TasksMax missing"
# The operator service prints mnemonics: it must never be logged (ZV-A14-3, RT2-H4).
[ "$(j '.services.operator.logging.driver')" = none ] && pass "operator service has log driver none" || fail "operator service is logged"
# The example agent has no network and no data volume (ZV-A14-7, ZV-A14-1).
[ "$(j '.services.agent.network_mode')" = none ] && pass "agent has no network" || fail "agent has a network"
[ "$(j '[.services.agent.volumes[]?.source] | join(",")')" = zenvoy-sock ] && pass "agent mounts only the socket volume" || fail "agent mounts more than the socket volume"
# The daemon's primary gid is not the agents' gid (ZV-A14-8).
[ "$(j '.services.zenvoyd.user')" = "10499:10499" ] && pass "daemon runs as 10499:10499" || fail "daemon user is not 10499:10499"
[ "$bad" = 0 ] && pass "compose services: no registry pull, hardened, bounded, rotated logs" || true

# The host-agent override shares only the socket directory; the data stays a named volume (RT2-M9).
HCFG=$(docker compose -f "$FILE" -f deploy/docker/compose.host-agent.yaml --profile '*' config --format json)
hj() { echo "$HCFG" | jq -r "$1"; }
# Every service that mounts the socket directory mounts the same source, so a status check reaches the daemon (ZV-B6-1).
[ "$(hj '[.services[].volumes[]? | select(.target == "/run/zenvoy") | .source] | unique | length')" = 1 ] \
  && pass "host-agent override: every service uses the same socket directory" || fail "host-agent override: services mount different socket sources"
[ "$(hj '[.services[].volumes[]? | select(.type == "bind") | .target] | unique | join(",")')" = /run/zenvoy ] \
  && [ "$(hj '[.services[].volumes[]? | select(.type == "bind") | .source] | unique | join(",")')" = /srv/zenvoy/sock ] \
  && [ "$(hj '[.services.zenvoyd.volumes[] | select(.target == "/data") | .type] | join(",")')" = volume ] \
  && pass "host-agent override bind-mounts only the socket directory" || fail "host-agent override shares more than the socket directory"

# Every base image is pinned by digest (ZV-A14-6).
grep -iE '^[[:space:]]*FROM ' deploy/docker/Dockerfile | grep -vq '@sha256:[0-9a-f]\{64\}' && fail "Dockerfile: FROM without a digest" || pass "Dockerfile base images pinned by digest"
grep -nE '(busybox|alpine|debian|ubuntu|rust|distroless)[^ ]*:[^ @]*( |$)' deploy/docker/smoke-test.sh | grep -v '@sha256:' | grep -q . \
  && fail "smoke-test.sh: image tag without a digest" || pass "smoke test images pinned by digest"

# The socket directory stays setgid 2750 (ZV-B6-2).
grep -q 'chmod 2750 /out/run/zenvoy' deploy/docker/Dockerfile && pass "socket directory is 2750" || fail "Dockerfile: socket directory mode is not 2750"

# The build context excludes secrets in any directory (ZV-A14-9).
for pat in '**/*.age' '**/*.sqlite' '**/*pass*' '.env'; do
  grep -qxF "$pat" .dockerignore || fail ".dockerignore lacks $pat"
done
[ "$bad" = 0 ] && echo "compose lint passed" || exit 1
