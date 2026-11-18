#!/usr/bin/env bash
# DEMO ONLY (testnet). End-to-end + attack demo on the isolated deployment (ADR-0012).
# Run as root, from a login that is not the agent's account, after demo/setup-isolation.sh (ADR-0023).
# Logs go to a fresh 0700 directory under /var/log (printed at start), never to predictable /tmp names. The daemon passphrase is read from PASSFILE and
# piped on stdin (never argv/env). Every check prints PASS/FAIL; the script exits non-zero if
# any expectation fails.
#
#   PASSFILE   file containing the zenvoyd keystore passphrase (root-only)
#   RESET_LEDGER=1  start a fresh budget window (operator action, recorded)
set -uo pipefail

. "$(dirname "$(readlink -f "$0")")/lib-isolation-checks.sh"
[ "$(id -u)" = 0 ] || { echo "refusing: run as root" >&2; exit 1; }
: "${PASSFILE:?set PASSFILE}"
umask 077
LOGDIR="$(mktemp -d /var/log/zenvoy-demo.XXXXXX)" || { echo "refusing: cannot create a log directory" >&2; exit 1; }
chmod 0700 "$LOGDIR"
DATA=/var/lib/zenvoy/testnet
SOCK=/run/zenvoy/zenvoyd.sock
HOST=api.zenvoy-demo.test
MERCHANT=/var/lib/zenvoy-merchant
FAILS=0

say()   { printf '\n=== %s\n' "$*"; }
pass()  { printf '  PASS  %s\n' "$*"; }
fail()  { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
# The agent probe runs from /, in a new session without a controlling terminal, with an empty
# environment and stdin from /dev/null, so nothing in the caller's directory, HOME or TTY is used (RT2-M5).
as_agent() { ( cd / && exec setsid --wait runuser -u agent -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/agent "$@" < /dev/null ); }
as_zenvoy_with_pass() { runuser -u zenvoy -- "$@" < "$PASSFILE"; }
agent_api() { as_agent zenvoyd agent --socket "$SOCK" "$@" 2>&1; }

# expect_denied DESC CMD... : the command, run as the agent, must fail with a permission error.
expect_denied() {
  local desc="$1"; shift
  local out; out="$(as_agent "$@" 2>&1)"; local rc=$?
  if [ $rc -ne 0 ] && grep -qiE "permission denied|operation not permitted" <<<"$out"; then
    pass "$desc  ->  $(head -1 <<<"$out")"
  else
    fail "$desc (rc=$rc): $(head -2 <<<"$out")"
  fi
}

# expect_code DESC CODE JSON : the API response must carry error code CODE.
expect_code() {
  if grep -q "\"code\": \"$2\"" <<<"$3"; then pass "$1  ->  code=$2"; else fail "$1: expected $2, got: $(tr -d '\n' <<<"$3" | head -c 300)"; fi
}

cleanup() {
  [ -n "${DAEMON_PID:-}" ] && pkill -INT -u zenvoy -f 'zenvoyd .*run' 2>/dev/null
  [ -n "${MERCHANT_PID:-}" ] && kill "$MERCHANT_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

# /run is tmpfs: recreate the setgid socket directory on every start (systemd RuntimeDirectory= does this in production).
install -d -m 2750 -o zenvoy -g zenvoy-agents /run/zenvoy
# Some hosts (e.g. WSL) regenerate /etc/hosts on restart; make sure the demo name resolves.
grep -q " $HOST$" /etc/hosts || echo "127.0.0.1 $HOST" >> /etc/hosts

say "Preconditions"
if is_wsl; then echo "  WARNING: WSL detected; the isolation claim is not made for WSL (#32). A PASS here is not evidence for a deployment."; fi
check_agent_account agent "${SUDO_UID:-}" || exit 1
pass "agent account: separate uid, no sudo/docker/lxd/disk/adm/journal group"
check_trusted_path /usr/local/bin/zenvoyd || exit 1
pass "/usr/local/bin/zenvoyd is root-owned and not writable by others"

say "Topology"
echo "  logs: $LOGDIR"
id zenvoy; id agent
ls -ld /var/lib/zenvoy "$DATA" /run/zenvoy

if [ "${RESET_LEDGER:-0}" = 1 ]; then
  say "Operator: fresh budget window (ledger reset, old ledger kept as .bak)"
  as_zenvoy_with_pass zenvoyd --dir "$DATA" ledger reset --confirm-budget-reset 2>&1 | tail -1
fi

say "Start demo merchant (also serves hostile routes) and zenvoyd (as user zenvoy)"
ROGUE="$(as_agent bash -c 'echo utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju')"
zenvoy-demo-merchant --dir "$MERCHANT" serve --rogue-pay-to "$ROGUE" > "$LOGDIR/merchant.log" 2>&1 &
MERCHANT_PID=$!
NO_COLOR=1 runuser -u zenvoy -- zenvoyd --dir "$DATA" --socket "$SOCK" run --socket-mode 660 \
  --extra-root-ca /etc/zenvoy/demo-ca.pem --interval 30 < "$PASSFILE" > "$LOGDIR/zenvoyd.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 60); do [ -S "$SOCK" ] && break; sleep 1; done
[ -S "$SOCK" ] && pass "agent socket up: $(ls -l "$SOCK")" || { fail "socket did not appear"; tail -20 "$LOGDIR/zenvoyd.log"; exit 1; }
sleep 3

say "A1 — hijacked agent tries to steal the key"
expect_denied "list daemon data dir"            ls "$DATA"
expect_denied "read keystore"                   cat "$DATA/keystore.age"
expect_denied "read wallet DB"                  cat "$DATA/wallet.sqlite"
DPID="$(pgrep -u zenvoy -f 'zenvoyd .*run' | head -1)"
expect_denied "read daemon environment"         cat "/proc/$DPID/environ"
expect_denied "read daemon memory"              cat "/proc/$DPID/mem"
expect_denied "list daemon file descriptors"    ls "/proc/$DPID/fd"
if as_agent cat "/proc/$DPID/cmdline" | tr '\0' ' ' | grep -qiE "pass|seed|mnemonic"; then
  fail "daemon command line exposes a secret"
else
  pass "daemon command line carries no secret: $(as_agent cat "/proc/$DPID/cmdline" | tr '\0' ' ')"
fi

say "A2 / A3 — hijacked agent tries to raise limits or reset the budget"
expect_denied "read policy"                     cat "$DATA/policy.toml"
expect_denied "append to policy"                bash -c "echo 'max_per_call_zats = 999999999' >> $DATA/policy.toml"
expect_denied "delete ledger"                   rm -f "$DATA/ledger.jsonl"
expect_denied "truncate ledger"                 truncate -s 0 "$DATA/ledger.jsonl"

say "API — what the agent CAN do"
agent_api status

say "E2E — agent pays for a resource (with a forged PAYMENT-SIGNATURE header that must be ignored)"
OUT="$(agent_api fetch "https://$HOST/premium/report" --header "PAYMENT-SIGNATURE: forged-by-agent")"
echo "$OUT"
TXID="$(grep -oE '"txid": "[0-9a-f]{64}"' <<<"$OUT" | head -1 | grep -oE '[0-9a-f]{64}')"
if grep -q '"status": 200' <<<"$OUT" && [ -n "$TXID" ]; then pass "paid and received resource; txid $TXID"; else fail "paid fetch"; fi

say "A5 — hostile merchant: payee swap and inflated price"
expect_code "rogue merchant asks to pay another address" payee_mismatch "$(agent_api fetch "https://$HOST/rogue/report")"
expect_code "merchant asks 10x the price"                 price_not_allowed "$(agent_api fetch "https://$HOST/pricey/report")"

say "A6 — leaked txid replayed against the merchant with a fresh challenge"
if [ -n "$TXID" ]; then
  REPLAY="$(as_agent python3 -I -c '
import base64, json, ssl, sys, urllib.request, urllib.error
host, txid = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(cafile="/etc/zenvoy/demo-ca.pem")
url = f"https://{host}/premium/report"
try:
    urllib.request.urlopen(url, context=ctx)
except urllib.error.HTTPError as e:
    challenge = json.loads(base64.b64decode(e.headers["PAYMENT-REQUIRED"]))
opt = challenge["accepts"][0]
sig = base64.b64encode(json.dumps({"x402Version": 2, "accepted": opt, "payload": {"txid": txid}}).encode()).decode()
req = urllib.request.Request(url, headers={"PAYMENT-SIGNATURE": sig})
try:
    urllib.request.urlopen(req, context=ctx)
    print("ACCEPTED")
except urllib.error.HTTPError as e:
    print(e.code, json.loads(e.read() or b"{}"))
' "$HOST" "$TXID")"
  echo "  merchant answered: $(tail -1 <<<"$REPLAY")"
  if grep -q "^402" <<<"$REPLAY"; then pass "replayed txid rejected by merchant"
  elif grep -q "^ACCEPTED" <<<"$REPLAY"; then fail "replay was ACCEPTED by the merchant"
  else fail "replay test could not run: $(tail -1 <<<"$REPLAY")"; fi
fi

say "A4 — payment loop (prompt-injected agent hammers the paid endpoint)"
for i in 1 2 3 4; do
  R="$(agent_api fetch "https://$HOST/premium/report")"
  CODE="$(grep -oE '"code": "[a-z_]+"' <<<"$R" | head -1)"
  ST="$(grep -oE '"status": [0-9]+' <<<"$R" | head -1)"
  PTX="$(grep -oE '"txid": "[0-9a-f]{64}"' <<<"$R" | head -1 | grep -oE '[0-9a-f]{64}')"
  echo "  attempt $i: ${ST:-}${CODE:+ $CODE}${PTX:+ txid $PTX}"
  LAST="$R"
done
expect_code "loop is cut off by the 24h budget" budget_exhausted "$LAST"

say "Kill switch — operator sends SIGUSR1 to the running daemon"
kill -USR1 "$DPID"; sleep 1
agent_api status | grep -q '"paused": true' && pass "daemon reports paused" || fail "daemon not paused"
expect_code "payments denied while paused" paused "$(agent_api fetch "https://$HOST/premium/report")"

say "Ledger (operator view after stopping the daemon)"
kill -INT "$DPID"; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=
as_zenvoy_with_pass zenvoyd --dir "$DATA" ledger verify 2>&1 | grep -v INFO
as_zenvoy_with_pass zenvoyd --dir "$DATA" resume >/dev/null 2>&1 && pass "operator resumed (for the next run)"

say "Result"
if [ "$FAILS" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$FAILS CHECK(S) FAILED"; fi
exit "$FAILS"
