#!/usr/bin/env bash
# DEMO ONLY (testnet). Sets up the reference isolated deployment on one Linux host (ADR-0012):
#
#   zenvoy   daemon user; owns /var/lib/zenvoy (0700): keystore, policy, ledger, wallet DB
#   agent    untrusted agent user; member of zenvoy-agents; owns nothing of zenvoyd's
#   /run/zenvoy  2750 zenvoy:zenvoy-agents (setgid) — holds the 0660 agent socket, the ONLY
#                thing the agent can reach
#
# Run as root, from a login that is NOT the agent's account (ADR-0023). Inputs (env):
#   SRC_TARGET   directory containing release builds of zenvoyd and zenvoy-demo-merchant. It must be
#                root-owned and not group/other-writable all the way up (build it from a root-owned
#                clone, never from a checkout or target/ dir the agent can write); refused otherwise.
#   WALLET_SRC   optional existing zenvoyd testnet data dir to migrate (keystore, wallet, ledger)
set -euo pipefail

# Trust the scripts themselves before sourcing anything: this directory, this file and the
# library must be root-owned and not group/other-writable up to / (ADR-0023). Inline on purpose.
_HERE="$(dirname "$(readlink -f "$0")")"
for _f in "$_HERE" "$_HERE/$(basename "$0")" "$_HERE/lib-isolation-checks.sh"; do
  _p="$(readlink -f -- "$_f")" || exit 1
  while :; do
    if [ "$(stat -c %u -- "$_p")" != 0 ] || [ $(( 8#$(stat -c %a -- "$_p") & 8#022 )) -ne 0 ]; then
      echo "refusing: $_p is not root-owned or is writable by group or other; run this script from a root-owned clone" >&2; exit 1
    fi
    [ "$_p" = / ] && break
    _p="$(dirname -- "$_p")"
  done
done
. "$_HERE/lib-isolation-checks.sh"
[ "$(id -u)" = 0 ] || { echo "refusing: run as root" >&2; exit 1; }
if is_wsl; then
  echo "WARNING: WSL detected. This demo was recorded on WSL2, where the isolation claim is not made (#32); do not read a PASS here as evidence for a deployment." >&2
fi

: "${SRC_TARGET:?set SRC_TARGET to the cargo release directory}"
WALLET_SRC="${WALLET_SRC:-}"
DATA=/var/lib/zenvoy/testnet
MERCHANT=/var/lib/zenvoy-merchant
HOST=api.zenvoy-demo.test

# Build-source checks first, before anything is created.
check_trusted_path "$SRC_TARGET/zenvoyd" || exit 1
check_trusted_path "$SRC_TARGET/zenvoy-demo-merchant" || exit 1

# Account checks need the accounts to exist. If one refuses, what this run created stays; say so.
CREATED=""
on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ -n "$CREATED" ]; then
    echo "NOTE: this run created:$CREATED. Nothing else was installed. To undo: userdel -r agent; userdel zenvoy; groupdel zenvoy-agents (only the ones listed)." >&2
  fi
}
trap on_exit EXIT
getent group zenvoy-agents >/dev/null || { groupadd --system zenvoy-agents; CREATED="$CREATED group:zenvoy-agents"; }
id zenvoy >/dev/null 2>&1 || { useradd --system --home-dir /var/lib/zenvoy --shell /usr/sbin/nologin zenvoy; CREATED="$CREATED user:zenvoy"; }
id agent >/dev/null 2>&1 || { useradd --create-home --shell /bin/bash agent; CREATED="$CREATED user:agent"; }
usermod -aG zenvoy-agents agent
preconditions_report agent || exit 1

install_trusted "$SRC_TARGET/zenvoyd" /usr/local/bin/zenvoyd || exit 1
install_trusted "$SRC_TARGET/zenvoy-demo-merchant" /usr/local/bin/zenvoy-demo-merchant || exit 1

install -d -m 0700 -o zenvoy -g zenvoy /var/lib/zenvoy
install -d -m 2750 -o zenvoy -g zenvoy-agents /run/zenvoy

if [ -n "$WALLET_SRC" ] && [ ! -e "$DATA" ]; then
  echo "WARNING: WALLET_SRC copies an existing wallet into the demo. Use a throwaway testnet wallet only, never one with real value." >&2
  cp -a "$WALLET_SRC" "$DATA"
  rm -f "$DATA/zenvoyd.sock" "$DATA/ledger.lock"
fi
chown -R zenvoy:zenvoy /var/lib/zenvoy
chmod 0700 /var/lib/zenvoy "$DATA"

install -d -m 0700 "$MERCHANT"
[ -e "$MERCHANT/merchant.ufvk" ] || /usr/local/bin/zenvoy-demo-merchant --dir "$MERCHANT" init >/dev/null
[ -e "$MERCHANT/cert.pem" ] || /usr/local/bin/zenvoy-demo-merchant --dir "$MERCHANT" cert --host "$HOST" >/dev/null
install -d -m 0755 /etc/zenvoy
install -m 0644 "$MERCHANT/ca.pem" /etc/zenvoy/demo-ca.pem
grep -q " $HOST\$" /etc/hosts || echo "127.0.0.1 $HOST" >> /etc/hosts

PAY_TO="$(cat "$MERCHANT/address.txt")"
umask 077
cat > "$DATA/policy.toml" <<EOF
# Demo policy: one merchant, pinned payee, small caps.
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = 150000          # price plus fee ceiling per payment is 75000: two paid responses, then budget_exhausted
max_fee_zats = 25000
max_payments_per_minute = 10
max_internal_per_day = 24

[domains."$HOST"]
pay_to = "$PAY_TO"
max_price_zats = 60000
EOF
chown zenvoy:zenvoy "$DATA/policy.toml"
chmod 0600 "$DATA/policy.toml"

echo "setup done: daemon data $DATA (zenvoy, 0700), socket dir /run/zenvoy (2750), merchant pays-to $PAY_TO"
