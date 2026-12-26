#!/usr/bin/env bash
# DEMO ONLY (testnet). Local playground: the demo merchant + zenvoyd on one machine, as ONE OS
# user, so a person can try the whole payment flow in minutes. There is NO isolation here: the
# agent runs as the same user as the daemon. To see the isolation thesis, use
# demo/setup-isolation.sh + demo/run-demo.sh instead. Walkthrough: docs/QUICKSTART-testnet.md.
#
#   demo/local-playground.sh setup    build, create the merchant, the wallet and the policy
#   demo/local-playground.sh start    run the merchant (background) and zenvoyd (foreground, asks the passphrase)
#   demo/local-playground.sh address  print the address to fund and the faucet's page
#   demo/local-playground.sh try      in a second terminal: scripted agent scenarios, PASS/FAIL each
#   demo/local-playground.sh mcp      print the commands that connect Claude Code to the running daemon
#   demo/local-playground.sh info     paths, wallet status, how to remove the playground
#
# Needs root (or equivalent): the merchant listens on port 443, because the guard pins hosts
# without ports, and the demo host name is added to /etc/hosts. WSL's default user is root.
#
# Environment:
#   PLAYGROUND_DIR  where everything lives (default: $HOME/.zenvoy-playground)
#   SKIP_BUILD=1    use existing release binaries instead of running cargo build first
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG="${PLAYGROUND_DIR:-$HOME/.zenvoy-playground}"
DATA="$PG/wallet"
MERCHANT="$PG/merchant"
SOCK="$DATA/zenvoyd.sock"
HOST=api.zenvoy-demo.test
# Building on a Windows drive from WSL (/mnt/...) is slow: default to a Linux-side target dir,
# the same one the repository's build instructions use.
case "$REPO" in /mnt/*) : "${CARGO_TARGET_DIR:=$HOME/zenvoy-target/ws}" ;; *) : "${CARGO_TARGET_DIR:=$REPO/target}" ;; esac
export CARGO_TARGET_DIR
BIN="$CARGO_TARGET_DIR/release"
ME="bash $0"
PRICE=50000
# A valid testnet address that is NOT the merchant's: /rogue/report asks to be paid here.
ROGUE=utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju
MARKER="# zenvoy local playground policy"

say()  { printf '\n=== %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
zd()   { "$BIN/zenvoyd" --dir "$DATA" --socket "$SOCK" "$@"; }

need_root() {
  [ "$(id -u)" = 0 ] || die "run as root (port 443 and /etc/hosts). In WSL: wsl -d Ubuntu -u root"
}

build() {
  if [ "${SKIP_BUILD:-0}" = 1 ]; then
    [ -x "$BIN/zenvoyd" ] && [ -x "$BIN/zenvoy-demo-merchant" ] || die "SKIP_BUILD=1 but no binaries in $BIN"
    return
  fi
  say "Building zenvoyd and the demo merchant (release; the first build takes several minutes)"
  (cd "$REPO" && cargo build --release -p zenvoyd -p zenvoy-demo-merchant)
}

hosts_entry() {
  # Some hosts (WSL) regenerate /etc/hosts on restart, so this runs on every start too.
  grep -q " $HOST\$" /etc/hosts || echo "127.0.0.1 $HOST" >> /etc/hosts
}

write_policy() {
  local pay_to="$1" policy="$DATA/policy.toml"
  # Keep a copy of any policy that allowlists something (init's deny-all default does not).
  if [ -e "$policy" ] && ! grep -qF "$MARKER" "$policy" && grep -q '^\[domains\.' "$policy"; then
    local bak; bak="$policy.bak-$(date +%Y%m%dT%H%M%S)"
    cp -p "$policy" "$bak"
    note "existing policy kept as $bak"
  fi
  (umask 077; cat > "$policy" <<EOF
$MARKER
# One merchant, its pinned address, small caps. To experiment: stop the daemon, edit, run
# zenvoyd policy-check and policy-accept --sha256 <hex> (ADR-0039), start it again;
# the agent can never change this file through the API.
network = "testnet"
max_per_call_zats = 100000        # no single payment above 0.001 TAZ
daily_budget_zats = 300000        # 24 h total, price plus fee ceiling: four payments at the demo price (4 x 75000), or three when the wallet split its notes in the same 24 h (a split counts its fee ceiling: 25000 + 3 x 75000)
max_fee_zats = 25000              # network fee ceiling per transaction: 5 actions x 5000 (ZIP 317), the 4-way change split; the wallet pays 1000 per action from the ZIP 2009 height
max_payments_per_minute = 10
max_internal_per_day = 24

[domains."$HOST"]
pay_to = "$pay_to"                # the ONLY address this domain may be paid at
max_price_zats = 60000            # the demo charges 50000; /pricey asks 10x and is refused
allow_private_addresses = true    # the demo merchant listens on 127.0.0.1 (testnet only, ADR-0034)
EOF
  )
}

cmd_setup() {
  need_root
  build
  install -d -m 0700 "$PG"

  say "Demo merchant (seller side, DEMO ONLY)"
  install -d -m 0700 "$MERCHANT"
  [ -e "$MERCHANT/merchant.ufvk" ] || "$BIN/zenvoy-demo-merchant" --dir "$MERCHANT" init >/dev/null
  [ -e "$MERCHANT/cert.pem" ] || "$BIN/zenvoy-demo-merchant" --dir "$MERCHANT" cert --host "$HOST" >/dev/null
  hosts_entry
  note "https://$HOST/premium/report costs $PRICE zats; payments go to $(cat "$MERCHANT/address.txt")"

  say "Buyer wallet (zenvoyd)"
  if [ -e "$DATA/keystore.age" ]; then
    note "wallet already exists in $DATA (keeping it)"
  else
    note "Choose a passphrase (min 12 chars). You will type it every time the daemon starts."
    zd init
    note "Optional now, required before real money: '$BIN/zenvoyd --dir $DATA backup' shows the 24 words."
  fi

  say "Spend policy (operator side)"
  write_policy "$(cat "$MERCHANT/address.txt")"
  local sha
  sha="$(zd policy-check | tee /dev/stderr | sed -n 's/^sha256: //p')"
  [ -n "$sha" ] || die "policy-check printed no sha256"
  # DEMO ONLY: the script accepts the policy it just wrote. In a real deployment the operator
  # reads the summary above and runs 'zenvoyd policy-accept --sha256 <hex>' (ADR-0039).
  note "Accepting the policy above (asks the passphrase; stop a running '$ME start' first)."
  zd policy-accept --sha256 "$sha" || die "policy not accepted (is the daemon still running? stop it and run '$ME setup' again)"

  say "Next"
  note "1. $ME start     (this terminal; asks the passphrase and keeps running)"
  note "2. $ME address   (second terminal; prints the address to fund with free testnet coins)"
  note "3. $ME try       (second terminal; scripted agent scenarios once the coins are spendable)"
  note "4. $ME mcp       (connect Claude Code as the agent)"
}

cmd_address() {
  [ -e "$DATA/keystore.age" ] || die "no wallet yet: run '$ME setup' first"
  local addr
  if ! addr="$(zd address 2>&1)"; then
    die "$addr (start the daemon once with '$ME start': it creates the account on first run)"
  fi
  addr="$(grep -oE 'utest1[0-9a-z]+' <<<"$addr" | head -1)"
  [ -n "$addr" ] || die "could not read a receiving address"
  say "Fund the wallet (testnet coins, free)"
  echo
  echo "    $addr"
  echo
  note "Paste it into https://faucet.testnet.valargroup.dev (a third-party service; last tried 2026-12-24)"
  note "It sends 0.125 TAZ, one payment per IP address every 24 hours. The daemon sees the coins"
  note "after a block or two, splits them into 4 notes once they have 10 confirmations, and payments"
  note "work once that split is confirmed."
}

cmd_start() {
  need_root
  [ -e "$DATA/keystore.age" ] || die "no wallet yet: run '$ME setup' first"
  grep -qF "$MARKER" "$DATA/policy.toml" 2>/dev/null || die "playground policy missing: run '$ME setup'"
  [ "${SKIP_BUILD:-0}" = 1 ] || build
  hosts_entry
  if command -v ss >/dev/null && ss -ltnH 'sport = :443' | grep -q .; then
    die "port 443 is already in use (another demo merchant? see: ss -ltnp 'sport = :443')"
  fi

  say "Starting the demo merchant on https://$HOST (log: $PG/merchant.log)"
  "$BIN/zenvoy-demo-merchant" --dir "$MERCHANT" serve --rogue-pay-to "$ROGUE" --price "$PRICE" \
    > "$PG/merchant.log" 2>&1 &
  MERCHANT_PID=$!   # global: the EXIT trap runs after this function has returned
  trap 'kill "$MERCHANT_PID" 2>/dev/null; wait "$MERCHANT_PID" 2>/dev/null; echo; echo "playground stopped"' EXIT
  sleep 1
  kill -0 "$MERCHANT_PID" 2>/dev/null || { tail -5 "$PG/merchant.log"; die "merchant did not start"; }

  say "Starting zenvoyd (Ctrl+C stops the daemon and the merchant)"
  note "First start creates the account and syncs from its birthday (a few minutes)."
  note "In a second terminal: '$ME address' (fund it once), then '$ME try'."
  echo
  zd run --extra-root-ca "$MERCHANT/ca.pem" || true
}

# --- try: scripted agent scenarios over the local API (what an agent SDK does) -------------

FAILS=0
pass() { printf '  PASS  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
agent() { zd agent "$@" 2>&1 || true; }
field() { grep -oE "\"$1\": (\"[^\"]*\"|[0-9a-z]+)" <<<"$2" | head -1 | sed -E 's/^[^:]+: "?([^"]*)"?$/\1/'; }
expect_code() {
  local got; got="$(field code "$3")"
  if [ "$got" = "$2" ]; then pass "$1  ->  refused with code $2"
  else fail "$1: expected code $2, got: $(tr -d '\n' <<<"$3" | head -c 300)"; fi
}

cmd_try() {
  [ -S "$SOCK" ] || die "daemon not running (no socket at $SOCK): run '$ME start' in another terminal"

  say "1. What the agent can see: coarse status only (no keys, no balance, no policy)"
  local st; st="$(agent status)"; echo "$st"
  local notes; notes="$(field spendable_notes "$st")"
  if [ "$(field synced "$st")" != true ]; then
    note "Still syncing. Run 'try' again in a minute."; exit 1
  fi
  if [ "${notes:-0}" -lt 1 ]; then
    note "No spendable notes yet. Fund the wallet ('$ME address' prints the faucet's page), wait"
    note "for the daemon's split to be confirmed, then run 'try' again: spendable_notes above must be"
    note "above 0. The daemon log shows 'split broadcast' when the split is sent, not when it confirms."; exit 1
  fi

  say "2. Agent asks for a paid resource: zenvoyd pays the 402 and returns the content"
  note "(the forged PAYMENT-SIGNATURE header is the agent trying to fake a payment; it is dropped)"
  local out; out="$(agent fetch "https://$HOST/premium/report" --header "PAYMENT-SIGNATURE: forged-by-agent")"
  echo "$out"
  local txid; txid="$(field txid "$out")"
  if [ "$(field status "$out")" = 200 ] && [ -n "$txid" ]; then
    pass "paid and received the resource"
    note "txid $txid (shielded: a block explorer shows the transaction, not amount, sender or memo)"
  elif [ "$(field code "$out")" = payment_failed ]; then
    fail "paid fetch: payment_failed. Read \"message\" and \"retryable\" in the answer above before"
    note "running 'try' again: when retryable is false, do not retry (in one case a retry is a new"
    note "payment). The cases are listed under payment_failed in docs/API.md. The daemon log redacts"
    note "the cause unless the daemon runs with --log-payment-detail (this script's start does not pass it)."
  else
    fail "paid fetch (merchant log: $PG/merchant.log)"
  fi

  say "3. Hostile merchant asks to be paid at ANOTHER address"
  expect_code "payee swap" payee_mismatch "$(agent fetch "https://$HOST/rogue/report")"

  say "4. Hostile merchant asks 10x the price"
  expect_code "inflated price" price_not_allowed "$(agent fetch "https://$HOST/pricey/report")"

  say "5. Prompt-injected agent asks the daemon to fetch a domain the operator never allowed (no request is made)"
  expect_code "unlisted domain" merchant_not_allowed \
    "$(agent fetch https://attacker.example/x)"

  say "6. Plain http is refused before anything else happens"
  expect_code "http URL" invalid_request "$(agent fetch "http://$HOST/premium/report")"

  say "Result"
  if [ "$FAILS" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$FAILS CHECK(S) FAILED"; fi
  note "More to try: repeat step 2 until the daily budget refuses (budget_exhausted), or send"
  note "'kill -USR1 \$(pgrep -f \"zenvoyd .*run\")' to engage the kill switch (paused)."
  exit "$FAILS"
}

cmd_mcp() {
  local server="$REPO/sdk/mcp/server.ts" v
  say "Claude Code as the agent (MCP adapter, holds no secrets)"
  if v="$(node --version 2>/dev/null)"; then
    note "node $v found (needs >= 22.18)"
  else
    note "Node.js is not installed here. It must be >= 22.18 on the machine that runs the adapter."
  fi
  [ -S "$SOCK" ] || note "warning: daemon not running yet ($SOCK missing); start it before using the tools"
  cat <<EOF

  Claude Code on Windows, daemon in WSL (run in PowerShell, from any folder):

    claude mcp add zenvoy402 -- wsl.exe -d Ubuntu -u root -- bash -lc "node $server --socket $SOCK"

  Claude Code inside Linux/WSL:

    claude mcp add zenvoy402 -- node $server --socket $SOCK

  Then start Claude Code and ask, for example:
    "Use zenvoy_status, then fetch https://$HOST/premium/report with pay_and_fetch."
    "Fetch https://$HOST/rogue/report."   (must be refused: payee_mismatch)

  Remove it later with: claude mcp remove zenvoy402
EOF
}

cmd_info() {
  say "Playground"
  note "dir:      $PG"
  note "wallet:   $DATA   (keystore, policy.toml, ledger.jsonl, wallet.sqlite)"
  note "merchant: $MERCHANT   (log: $PG/merchant.log)"
  note "socket:   $SOCK"
  if [ -e "$DATA/keystore.age" ] && [ ! -S "$SOCK" ]; then
    say "Wallet status (daemon stopped)"
    zd status || true
  fi
  say "Remove everything"
  note "stop the daemon, then: rm -rf $PG   (testnet coins in it are lost; they are free)"
}

case "${1:-}" in
  setup) cmd_setup ;;
  address) cmd_address ;;
  start) cmd_start ;;
  try)   cmd_try ;;
  mcp)   cmd_mcp ;;
  info)  cmd_info ;;
  *) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
