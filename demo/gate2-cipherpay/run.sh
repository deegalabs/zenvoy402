#!/usr/bin/env bash
# DEMO ONLY — gate 2: one paid x402 payment on TESTNET from zenvoyd to CipherPay's open-source
# x402 middleware (@cipherpay/x402) and a self-hosted CipherPay facilitator (cipherpay-api), all
# local in Docker. The facilitator reads the chain through our explorer shim over lightwalletd
# (zenvoy-gate2-shim), so no CipherPay, ZecBlock, CipherScan or CoinGecko service is contacted.
# Not an isolation demonstration (see the transcript's "What this does not show").
#
#   export GATE2_STATE=$(mktemp -d)        # private state dir (0700, Linux filesystem); reuse it
#   DOCKER=docker.exe demo/gate2-cipherpay/run.sh <stage>
#
# Stages, in order (each is resumable; `all` runs setup to report):
#   preflight build keys facilitator register addrcheck seller wallet daemon fund pay negatives
#   deadline evidence report cleanup
# Payment time baseline (separate, not in `all`): run `watch` before `fund` and `latency` after
# it, then `report` and `cleanup`:
#   GATE2_DAILY_BUDGET=2000000 ... run.sh preflight build keys facilitator register addrcheck \
#     seller wallet daemon watch fund latency report
#   then copy lat/e2e-payment-time.{json,md} and report.txt out of the state dir and run cleanup
# `latency` makes LAT_N (default 20) paid requests one after another, with a random pause of
# 0..LAT_MAX_GAP s (default 25) before each, and writes lat/e2e-payment-time.{json,md} in the
# state dir (latency_report.py joins the logs; python3 on the host). Copy them out before cleanup.
# `cleanup` removes only gate2-* containers, networks, volumes and images, then the state dir
# (passphrase, API key, merchant keys): copy $GATE2_STATE/report.txt out first, or set
# GATE2_KEEP_STATE=1 to keep the directory. GATE2_STATE must be a new empty directory (the script
# marks it); cleanup keeps it and fails if docker did not answer or any gate2-* object is left.
# Nothing here deletes a funded wallet on failure: there is no cleanup trap.
#
# Outward traffic: GitHub (two pinned git fetches) and package registries during `build`,
# testnet.zec.rocks (zenvoyd, shim, watcher), the faucet (npm registry + faucet service, in a container).
set -euo pipefail

DOCKER=${DOCKER:-docker}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)

# Pins. Product image: the commit under test (full sha only). Tools image: the commit that holds
# this demo. Third-party code: 40-character commit ids, verified by git inside the builds.
ZENVOYD_SHA=${ZENVOYD_SHA:-6282929add95c2c6d96b125638dcf341c6f235b5}
TOOLS_SHA=${TOOLS_SHA:-$(git -C "$REPO" rev-parse HEAD)}
CIPHERPAY_API_SHA=0f2f1fa28728197a821b566eff0ee0219a98c7e7
CIPHERPAY_X402_SHA=f9b944af37cd7cdf6288929bcac323fc2390f795
# This run is pinned to 2026-11-20. This faucet version stopped working when NU8 activated on testnet;
# to run the demo again, fund the address by hand (docs/QUICKSTART-testnet.md, step 4).
FAUCET_PKG=zcash-faucet@1.2.1
FAUCET_INTEGRITY=sha512-O1pWRlKq8wcm+QIzG7xVq8EB2jKqBFIrst2pIMWjSOI7E7ljKsqAYyMaVMZadjzKrKqnqxImma2oQ+rRdc6LnA==
BUSYBOX=busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
NODE=node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54

HOST=seller.gate2.test
PRICE_ZATS=50000
# 24 h budget in the buyer's policy. The gate 2 run keeps 500,000; the latency stage's 20 paid
# requests need 20 x (50,000 + fee), so that run sets GATE2_DAILY_BUDGET=2000000.
DAILY_BUDGET=${GATE2_DAILY_BUDGET:-500000}
[[ $DAILY_BUDGET =~ ^[0-9]+$ ]] || { echo "GATE2_DAILY_BUDGET must be a number of zats" >&2; exit 1; }
# A valid testnet address that is NOT the merchant's (same as demo/local-playground.sh).
ROGUE=utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju

IMG_ZENVOYD=gate2-zenvoyd:${ZENVOYD_SHA:0:12}
IMG_ZENVOYD_CA=gate2-zenvoyd-ca:${ZENVOYD_SHA:0:12}
IMG_TOOLS=gate2-tools:${TOOLS_SHA:0:12}
IMG_FAC=gate2-facilitator:${CIPHERPAY_API_SHA:0:12}
IMG_SELLER=gate2-seller:${CIPHERPAY_X402_SHA:0:12}

# ADR-0020 hardening for every container this script starts.
HARD_BASE=(--read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp --ulimit core=0 --init)
HARD=("${HARD_BASE[@]}" --log-driver local --log-opt max-size=10m --log-opt max-file=3)

: "${GATE2_STATE:?set GATE2_STATE to a private directory, e.g. export GATE2_STATE=\$(mktemp -d)}"
case "$GATE2_STATE" in /mnt/*) echo "GATE2_STATE must be on the Linux filesystem" >&2; exit 1 ;; esac
mkdir -p "$GATE2_STATE"
chmod 700 "$GATE2_STATE"
# Resolve symlinks, so cleanup removes the real directory and not just a link to it.
S=$(cd -- "$GATE2_STATE" && pwd -P)
# The script owns a state dir only if it marked it while it was empty; cleanup's rm -rf needs
# the mark, so a GATE2_STATE pointing at a directory with other content is refused here.
OWN=$S/.gate2-state
if [ ! -e "$OWN" ]; then
  entries=$(ls -A -- "$S") || { echo "cannot list GATE2_STATE $S" >&2; exit 1; }
  [ -z "$entries" ] || { echo "GATE2_STATE $S is not empty and was not created by this script; use a new empty directory" >&2; exit 1; }
  : > "$OWN"
fi
PASSFILE=$S/passphrase
M=$S/merchant
T=$S/transcript.log
mkdir -p "$M"
chmod 700 "$M"

d() { "$DOCKER" "$@"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { printf '\n=== [%s] %s\n' "$(now)" "$*"; }
note() { printf '    %s\n' "$*"; }
cmd() { printf '+ %s\n' "$*"; }
die() { printf 'FAIL  %s\n' "$*"; exit 1; }
pass() { printf 'PASS  %s\n' "$*"; }
done_stage() { date -u +%s > "$S/stage.$1"; }
have_stage() { [ -e "$S/stage.$1" ]; }
exists() { d "$1" inspect "$2" >/dev/null 2>&1; }
full_sha() { [[ $1 =~ ^[0-9a-f]{40}$ ]] || die "not a full 40-character sha: $1"; }

agent() { # agent <name-suffix> <args...>: untrusted side, no network, socket only
  # The client timeout is longer than --max-wait 600 plus proving: if the agent process died
  # mid-call, the merchant's 200 would arrive with no reader and a retry would pay again.
  local n=$1; shift
  timeout 1100 "$DOCKER" run --rm --name "gate2-agent-$n" "${HARD[@]}" --pids-limit 64 --memory 256m \
    --user 10001:10500 --network none -v gate2-zenvoy-sock:/run/zenvoy \
    --entrypoint /usr/local/bin/zenvoyd "$IMG_ZENVOYD" --socket /run/zenvoy/zenvoyd.sock agent "$@" </dev/null
}

operator() { # operator <args...>: one-shot zenvoyd command on the data volume, never logged
  d run --rm -i --name gate2-op "${HARD_BASE[@]}" --pids-limit 256 --memory 2g --log-driver none \
    --user 10499:10499 --network none \
    -v gate2-zenvoy-data:/data -v gate2-zenvoy-sock:/run/zenvoy "$IMG_ZENVOYD_CA" "$@"
}

fac_api() { # fac_api <METHOD> <path>: API key + body on stdin; prints "<body>\n<http code>"
  # The key goes from stdin to a 0600 file on the facilitator's /tmp tmpfs (dash printf is a
  # builtin), so it is never in a process argument, the environment or this script's output.
  local method=$1 path=$2
  { head -n 1 "$M/api-key"; cat; } | d exec -i gate2-fac sh -c '
    umask 077; read -r k; f=/tmp/h.$$; printf "Authorization: Bearer %s\n" "$k" > "$f"
    if [ "$0" = GET ]; then curl -sS -m 30 -H @"$f" -w "\n%{http_code}\n" "http://127.0.0.1:3080$1"
    else curl -sS -m 30 -H @"$f" -H "Content-Type: application/json" --data-binary @- -w "\n%{http_code}\n" "http://127.0.0.1:3080$1"; fi
    rc=$?; rm -f "$f"; exit $rc' "$method" "$path"
}

probe() { # probe <cmd...>: a throwaway container on the internal network (facilitator image has curl)
  d run --rm -i "${HARD[@]}" --pids-limit 64 --network gate2-int --entrypoint sh "$IMG_FAC" -c "$*"
}

field() { jq -r "$1 // empty" 2>/dev/null; }

absent() { # absent <label> <secret file> <text>: PASS only if the text was produced and lacks the secret
  local label=$1 secret=$2 text=$3 rc
  [ -s "$secret" ] || die "$label: secret file missing, nothing checked"
  [ -n "$text" ] || die "$label: empty output, nothing checked"
  grep -qF -f "$secret" <<<"$text" && rc=0 || rc=$?
  case "$rc" in
    0) die "$label: secret found" ;;
    1) pass "$label" ;;
    *) die "$label: grep failed (exit $rc), nothing checked" ;;
  esac
}

# ---------------------------------------------------------------------------------------------

stage_preflight() {
  say "preflight"
  full_sha "$ZENVOYD_SHA"; full_sha "$TOOLS_SHA"; full_sha "$CIPHERPAY_API_SHA"; full_sha "$CIPHERPAY_X402_SHA"
  git -C "$REPO" cat-file -e "$ZENVOYD_SHA^{commit}" || die "commit $ZENVOYD_SHA not in this repository"
  git -C "$REPO" cat-file -e "$TOOLS_SHA^{commit}" || die "commit $TOOLS_SHA not in this repository"
  git -C "$REPO" merge-base --is-ancestor "$ZENVOYD_SHA" "$TOOLS_SHA" || die "tools commit does not descend from the product commit"
  local prod_diff
  prod_diff=$(git -C "$REPO" diff --stat "$ZENVOYD_SHA" "$TOOLS_SHA" -- crates deploy rust-toolchain.toml)
  [ -z "$prod_diff" ] && pass "no product change between $ZENVOYD_SHA (zenvoyd image) and $TOOLS_SHA (tools image)" \
    || die "product files differ between the two commits: $prod_diff"
  note "zenvoyd image commit: $ZENVOYD_SHA"
  note "tools image commit:   $TOOLS_SHA"
  note "cipherpay-api:        $CIPHERPAY_API_SHA"
  note "cipherpay-x402:       $CIPHERPAY_X402_SHA"
  note "docker: $(d version --format 'client {{.Client.Version}} server {{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})')"
  note "disk: $(df -h /home | tail -1)"
  local avail_kb; avail_kb=$(df -Pk /home | awk 'NR==2 {print $4}')
  [ "$avail_kb" -gt 5000000 ] || die "less than 5 GB free on /home"
  if [ ! -e "$PASSFILE" ]; then
    (umask 077; printf 'gate2 throwaway %s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$PASSFILE")
    note "throwaway wallet passphrase generated into a 0600 file in the state dir (never printed)"
  fi
  done_stage preflight
}

stage_build() {
  say "build images"
  local t0
  if ! exists image "$IMG_ZENVOYD"; then
    t0=$(date +%s); cmd "git archive $ZENVOYD_SHA | docker build -f deploy/docker/Dockerfile -t $IMG_ZENVOYD -"
    git -C "$REPO" archive --format=tar "$ZENVOYD_SHA" | d build -q -f deploy/docker/Dockerfile -t "$IMG_ZENVOYD" - >/dev/null
    note "built in $(( $(date +%s) - t0 )) s"
  fi
  if ! exists image "$IMG_TOOLS"; then
    t0=$(date +%s); cmd "git archive $TOOLS_SHA | docker build -f demo/gate2-cipherpay/docker/tools.Dockerfile -t $IMG_TOOLS -"
    git -C "$REPO" archive --format=tar "$TOOLS_SHA" | d build -q -f demo/gate2-cipherpay/docker/tools.Dockerfile -t "$IMG_TOOLS" - >/dev/null
    note "built in $(( $(date +%s) - t0 )) s"
  fi
  if ! exists image "$IMG_FAC"; then
    t0=$(date +%s); cmd "docker build --build-arg CIPHERPAY_API_SHA=$CIPHERPAY_API_SHA -t $IMG_FAC - < facilitator.Dockerfile"
    git -C "$REPO" archive --format=tar "$TOOLS_SHA" demo/gate2-cipherpay/docker/facilitator.Dockerfile \
      | d build -q -f demo/gate2-cipherpay/docker/facilitator.Dockerfile --build-arg CIPHERPAY_API_SHA="$CIPHERPAY_API_SHA" -t "$IMG_FAC" - >/dev/null
    note "built in $(( $(date +%s) - t0 )) s"
  fi
  if ! exists image "$IMG_SELLER"; then
    t0=$(date +%s); cmd "docker build --build-arg CIPHERPAY_X402_SHA=$CIPHERPAY_X402_SHA -t $IMG_SELLER (seller.Dockerfile + seller/)"
    git -C "$REPO" archive --format=tar "$TOOLS_SHA" demo/gate2-cipherpay/docker/seller.Dockerfile demo/gate2-cipherpay/seller \
      | d build -q -f demo/gate2-cipherpay/docker/seller.Dockerfile --build-arg CIPHERPAY_X402_SHA="$CIPHERPAY_X402_SHA" -t "$IMG_SELLER" - >/dev/null
    note "built in $(( $(date +%s) - t0 )) s"
  fi
  for i in "$IMG_ZENVOYD" "$IMG_TOOLS" "$IMG_FAC" "$IMG_SELLER"; do
    note "$i  $(d image inspect "$i" --format '{{.Id}}  user={{.Config.User}}')"
  done
  say "third-party provenance recorded inside the images"
  d run --rm --entrypoint cat "$IMG_FAC" /usr/local/share/gate2/cipherpay-api.txt
  d run --rm --entrypoint cat "$IMG_SELLER" /usr/local/share/gate2/cipherpay-x402.txt /usr/local/share/gate2/seller.sha256
  d run --rm --entrypoint cat "$IMG_SELLER" /usr/local/share/gate2/cipherpay-x402-dist.sha256
  grep -q "^commit $CIPHERPAY_API_SHA$" <(d run --rm --entrypoint cat "$IMG_FAC" /usr/local/share/gate2/cipherpay-api.txt) \
    && pass "facilitator image built from cipherpay-api $CIPHERPAY_API_SHA" || die "facilitator provenance"
  grep -q "^commit $CIPHERPAY_X402_SHA$" <(d run --rm --entrypoint cat "$IMG_SELLER" /usr/local/share/gate2/cipherpay-x402.txt) \
    && pass "seller image built from cipherpay-x402 $CIPHERPAY_X402_SHA" || die "seller provenance"
  # The CA layer needs the CA from `keys`; built there.
  done_stage build
}

stage_keys() {
  say "merchant keys (zenvoy-demo-merchant) and throwaway TLS certificate for $HOST"
  exists volume gate2-merchant || d volume create gate2-merchant >/dev/null
  if [ ! -s "$M/address.txt" ]; then
    d run --rm "${HARD[@]}" --network none -v gate2-merchant:/work --entrypoint /usr/local/bin/zenvoy-demo-merchant \
      "$IMG_TOOLS" --dir /work/m init >/dev/null
    d run --rm "${HARD[@]}" --network none -v gate2-merchant:/work --entrypoint /usr/local/bin/zenvoy-demo-merchant \
      "$IMG_TOOLS" --dir /work/m cert --host "$HOST"
    # Copied one by one. mnemonic.txt never leaves the volume; merchant.ufvk goes only to the
    # facilitator registration, never to the seller.
    for f in address.txt ca.pem cert.pem key.pem merchant.ufvk; do
      # --log-driver none: this helper prints key material (key.pem, merchant.ufvk) to stdout.
      (umask 077; d run --rm --log-driver none --network none -v gate2-merchant:/work:ro "$BUSYBOX" cat "/work/m/$f" > "$M/$f")
    done
    printf '%s\n' "$ROGUE" > "$M/rogue-address.txt"
  fi
  note "merchant address (index 0, Orchard receiver only): $(cat "$M/address.txt")"
  note "CA sha256: $(sha256sum "$M/ca.pem" | cut -d' ' -f1)"
  if ! exists image "$IMG_ZENVOYD_CA"; then
    cmd "docker build -t $IMG_ZENVOYD_CA (FROM $IMG_ZENVOYD + /gate2/ca.pem)"
    local ctx; ctx=$(mktemp -d "$S/ctx.XXXX")
    cp "$M/ca.pem" "$ctx/ca.pem"; chmod 644 "$ctx/ca.pem"
    printf 'FROM %s\nCOPY ca.pem /gate2/ca.pem\n' "$IMG_ZENVOYD" > "$ctx/Dockerfile"
    tar -C "$ctx" -cf - Dockerfile ca.pem | d build -q -t "$IMG_ZENVOYD_CA" - >/dev/null
    rm -rf "$ctx"
  fi
  done_stage keys
}

stage_facilitator() {
  say "networks, explorer shim, facilitator"
  exists network gate2-int || { cmd "docker network create --internal gate2-int"; d network create --internal gate2-int >/dev/null; }
  exists network gate2-egress || { cmd "docker network create gate2-egress"; d network create gate2-egress >/dev/null; }
  if ! exists container gate2-shim; then
    cmd "docker run -d --name gate2-shim --network gate2-int --network gate2-egress $IMG_TOOLS"
    d run -d --name gate2-shim "${HARD[@]}" --pids-limit 64 --memory 256m \
      --network gate2-int --network gate2-egress "$IMG_TOOLS" >/dev/null
  fi
  exists volume gate2-fac-data || d volume create gate2-fac-data >/dev/null
  if ! exists container gate2-fac; then
    cmd "docker run -d --name gate2-fac --network gate2-int --network-alias $HOST -e NETWORK=testnet -e API_HOST=127.0.0.1 -e ZECBLOCK_API_URL=http://gate2-shim:8080 -e CIPHERSCAN_API_URL=http://gate2-shim:8080 -e COINGECKO_API_URL=http://127.0.0.1:9 $IMG_FAC"
    d run -d --name gate2-fac "${HARD[@]}" --pids-limit 256 --memory 1g \
      --network gate2-int --network-alias "$HOST" -v gate2-fac-data:/data \
      -e NETWORK=testnet -e API_HOST=127.0.0.1 -e API_PORT=3080 -e DATABASE_URL=sqlite:/data/cipherpay.db \
      -e ZECBLOCK_API_URL=http://gate2-shim:8080 -e CIPHERSCAN_API_URL=http://gate2-shim:8080 \
      -e COINGECKO_API_URL=http://127.0.0.1:9 -e RUST_LOG=info "$IMG_FAC" >/dev/null
  fi
  local ok=""
  for _ in $(seq 1 60); do
    if d exec gate2-fac curl -sf -m 5 http://127.0.0.1:3080/api/x402/supported >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  [ -n "$ok" ] || { d logs --tail 40 gate2-fac; die "facilitator not ready"; }
  cmd "docker exec gate2-fac curl http://127.0.0.1:3080/api/x402/supported"
  d exec gate2-fac curl -sS -m 5 http://127.0.0.1:3080/api/x402/supported; echo
  pass "facilitator answers on its loopback"
  cmd "docker exec gate2-fac curl http://gate2-shim:8080/v1/network/blockchain-info"
  d exec gate2-fac curl -sS -m 10 http://gate2-shim:8080/v1/network/blockchain-info; echo
  done_stage facilitator
}

stage_register() {
  say "register the merchant's viewing key with the self-hosted facilitator"
  if [ ! -s "$M/api-key" ]; then
    cmd "docker exec -i gate2-fac curl -X POST http://127.0.0.1:3080/api/merchants  (body: {\"ufvk\": <merchant.ufvk>} from stdin)"
    (umask 077
     jq -cn --rawfile k "$M/merchant.ufvk" '{name: "gate2 demo merchant", ufvk: ($k | rtrimstr("\n"))}' \
       | d exec -i gate2-fac curl -sS -m 30 -H 'Content-Type: application/json' --data-binary @- \
           -w '\n%{http_code}\n' http://127.0.0.1:3080/api/merchants > "$M/register.out")
    local code; code=$(tail -1 "$M/register.out")
    [ "$code" = 201 ] || die "registration answered HTTP $code"
    (umask 077; head -n -1 "$M/register.out" | jq -r .api_key > "$M/api-key")
    note "HTTP $code; merchant_id $(head -n -1 "$M/register.out" | jq -r .merchant_id); api_key, dashboard_token, webhook_secret saved 0600 (redacted)"
  fi
  [[ $(cat "$M/api-key") == cpay_sk_* ]] && pass "API key stored (expected secret-key prefix present, value redacted)" || die "no API key"
  done_stage register
}

verify_body() { # verify_body <payTo>: x402 v2 verify request with a dummy (never broadcast) txid
  jq -cn --arg p "$1" --arg a "$PRICE_ZATS" --arg t "$(printf '0%.0s' $(seq 1 64))" '{
    x402Version: 2,
    paymentPayload: {x402Version: 2, payload: {txid: $t},
      accepted: {scheme: "exact", network: "zcash:testnet", asset: "ZEC", amount: $a, payTo: $p, maxTimeoutSeconds: 600, extra: {}}},
    paymentRequirements: {scheme: "exact", network: "zcash:testnet", asset: "ZEC", amount: $a, payTo: $p, maxTimeoutSeconds: 600, extra: {}}}'
}

stage_addrcheck() {
  say "address check both ways (T4): the pinned address is the one the facilitator accepts"
  local out code
  cmd "POST /api/x402/v2/verify  payTo=<merchant address.txt>  txid=000…000"
  out=$(verify_body "$(cat "$M/address.txt")" | fac_api POST /api/x402/v2/verify); code=$(tail -1 <<<"$out")
  echo "$out"
  [ "$code" = 200 ] && grep -q payment_not_confirmed <<<"$out" \
    && pass "merchant address: HTTP 200, payment_not_confirmed (address accepted, dummy txid unknown)" \
    || die "merchant address not accepted by the facilitator (HTTP $code); stop"
  cmd "POST /api/x402/v2/verify  payTo=<another testnet address>  txid=000…000"
  out=$(verify_body "$ROGUE" | fac_api POST /api/x402/v2/verify); code=$(tail -1 <<<"$out")
  echo "$out"
  [ "$code" = 400 ] && grep -q requirements-mismatch <<<"$out" \
    && pass "other address: HTTP 400 requirements-mismatch" || die "facilitator did not refuse another payTo (HTTP $code)"
  done_stage addrcheck
}

stage_seller() {
  say "seller (our Express wrapper around @cipherpay/x402) in the facilitator's network namespace"
  if ! exists volume gate2-seller-files; then
    d volume create gate2-seller-files >/dev/null
    # Exactly these five files, owned by the seller's uid (node, 1000), read-only.
    tar -C "$M" --owner=1000 --group=1000 --mode=0400 -cf - address.txt rogue-address.txt api-key cert.pem key.pem \
      | d run --rm -i --log-driver none --network none -v gate2-seller-files:/s "$BUSYBOX" sh -c 'tar -xf - -C /s && chown 1000:1000 /s && chmod 0500 /s'
  fi
  d run --rm --network none -v gate2-seller-files:/s:ro "$BUSYBOX" ls -ln /s
  if ! exists container gate2-seller; then
    cmd "docker run -d --name gate2-seller --network container:gate2-fac --user 1000:1000 -v gate2-seller-files:/run/seller:ro $IMG_SELLER"
    d run -d --name gate2-seller "${HARD[@]}" --pids-limit 128 --memory 512m \
      --network container:gate2-fac --user 1000:1000 -v gate2-seller-files:/run/seller:ro "$IMG_SELLER" >/dev/null
  fi
  local ok=""
  for _ in $(seq 1 30); do d logs gate2-seller 2>&1 | grep -q 'listening on :443' && { ok=1; break; }; sleep 1; done
  [ -n "$ok" ] || { d logs gate2-seller; die "seller did not start"; }
  pass "seller listening on :443 as uid $(d inspect gate2-seller --format '{{.Config.User}}') (no root, no sysctl)"
  say "a plain request gets CipherPay's 402 (curl from another container on gate2-int)"
  local hdr
  hdr=$(probe 'cat > /tmp/ca.pem; curl -sS -m 10 --cacert /tmp/ca.pem -o /dev/null -D - https://'"$HOST"'/premium/report' < "$M/ca.pem")
  grep -i '^HTTP/' <<<"$hdr"
  grep -qi '^HTTP/[0-9.]* 402' <<<"$hdr" || die "no 402"
  note "decoded PAYMENT-REQUIRED:"
  grep -i '^payment-required:' <<<"$hdr" | cut -d' ' -f2- | tr -d '\r' | base64 -d | jq .
  done_stage seller
}

stage_wallet() {
  say "zenvoyd wallet (throwaway, testnet) and policy"
  exists volume gate2-zenvoy-data || d volume create gate2-zenvoy-data >/dev/null
  exists volume gate2-zenvoy-sock || d volume create gate2-zenvoy-sock >/dev/null
  if ! have_stage wallet-init; then
    cmd "cat passphrase passphrase | docker run -i --log-driver none ... $IMG_ZENVOYD_CA init"
    cat "$PASSFILE" "$PASSFILE" | operator init >/dev/null
    done_stage wallet-init
  fi
  local addr; addr=$(cat "$M/address.txt")
  cmd "write /data/testnet/policy.toml (0600, uid 10499)"
  cat <<EOF | tee "$S/policy.toml" | d run --rm -i --network none -v gate2-zenvoy-data:/data "$BUSYBOX" \
      sh -c 'cat > /data/testnet/policy.toml && chown 10499:10499 /data/testnet/policy.toml && chmod 600 /data/testnet/policy.toml'
# gate 2 (DEMO ONLY, testnet): one seller, pinned to the merchant's index-0 address.
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = $DAILY_BUDGET
max_payments_per_minute = 10
max_fee_zats = 25000

[domains."$HOST"]
pay_to = "$addr"
max_price_zats = 60000
allow_private_addresses = true   # the seller is on a private Docker network (testnet only, ADR-0034)
EOF
  cat "$S/policy.toml"
  cmd "zenvoyd policy-check"
  local sha
  sha=$(operator policy-check </dev/null | tee /dev/stderr | sed -n 's/^sha256: //p')
  [ -n "$sha" ] || die "policy-check printed no sha256"
  cmd "cat passphrase | zenvoyd policy-accept --sha256 $sha"
  operator policy-accept --sha256 "$sha" < "$PASSFILE"
  done_stage wallet
}

stage_daemon() {
  say "zenvoyd run (trusted side: gate2-int + gate2-egress, data and socket volumes)"
  if exists container gate2-zenvoyd && [ "$(d inspect gate2-zenvoyd --format '{{.State.Running}}')" = true ]; then
    note "already running"
  else
    exists container gate2-zenvoyd && d rm -f gate2-zenvoyd >/dev/null
    cmd "cat passphrase | docker run -i --name gate2-zenvoyd --user 10499:10499 --network gate2-int --network gate2-egress $IMG_ZENVOYD_CA run --extra-root-ca /gate2/ca.pem --socket-mode 660 --max-wait 600"
    cat "$PASSFILE" | setsid nohup "$DOCKER" run -i --sig-proxy=false --name gate2-zenvoyd "${HARD[@]}" \
      --pids-limit 256 --memory 2g --stop-timeout 45 --user 10499:10499 \
      --network gate2-int --network gate2-egress \
      -v gate2-zenvoy-data:/data -v gate2-zenvoy-sock:/run/zenvoy \
      "$IMG_ZENVOYD_CA" run --extra-root-ca /gate2/ca.pem --socket-mode 660 --max-wait 600 \
      > "$S/zenvoyd-client.out" 2>&1 &
  fi
  local out="" ok=""
  for _ in $(seq 1 90); do
    if out=$(agent st status 2>/dev/null) && grep -q '"ok": *true' <<<"$out"; then ok=1; break; fi
    sleep 4
  done
  [ -n "$ok" ] || { d logs --tail 40 gate2-zenvoyd 2>&1; die "agent cannot reach the daemon"; }
  echo "$out"
  pass "agent container (uid 10001:10500, no network) reaches the daemon over the socket volume"
  [ "$(d inspect gate2-zenvoyd --format '{{.HostConfig.ReadonlyRootfs}}')" = true ] && pass "zenvoyd: read-only root filesystem" || die "rootfs writable"
  d inspect gate2-zenvoyd --format '{{json .HostConfig.CapDrop}}' | grep -q ALL && pass "zenvoyd: all capabilities dropped" || die "capabilities"
  local envargs logs
  envargs=$(d inspect gate2-zenvoyd --format '{{json .Config.Env}} {{json .Args}}') || die "docker inspect failed; nothing checked"
  absent "zenvoyd: passphrase not in container env or args" "$PASSFILE" "$envargs"
  logs=$(d logs gate2-zenvoyd 2>&1) || die "docker logs failed; nothing checked"
  absent "zenvoyd: passphrase not in container logs" "$PASSFILE" "$logs"
  done_stage daemon
}

stage_fund() {
  say "fund the throwaway wallet from the testnet faucet ($FAUCET_PKG, in a container, no volumes)"
  local st
  st=$(agent st status 2>/dev/null || true)
  if [ "$(field .result.spendable_notes <<<"$st")" -ge 2 ] 2>/dev/null; then note "already spendable"; echo "$st"; done_stage fund; return; fi
  if ! have_stage faucet; then
    local addr
    addr=$(operator address </dev/null 2>&1 | grep -oE 'utest1[0-9a-z]+' | head -1)
    [ -n "$addr" ] || die "no receiving address"
    note "wallet receiving address: $addr"
    cmd "docker run --network gate2-egress --user 1000 $NODE npm view $FAUCET_PKG dist.integrity"
    local integ
    integ=$(d run --rm "${HARD[@]}" --pids-limit 128 --memory 512m --user 1000:1000 --network gate2-egress \
      -e HOME=/tmp -e npm_config_cache=/tmp/npm "$NODE" npm view "$FAUCET_PKG" dist.integrity 2>/dev/null)
    note "dist.integrity: $integ"
    [ "$integ" = "$FAUCET_INTEGRITY" ] || die "faucet package integrity differs from the pinned value"
    cmd "docker run --network gate2-egress --user 1000 -e npm_config_ignore_scripts=true $NODE npx -y $FAUCET_PKG $addr"
    local t0; t0=$(date +%s)
    # npx runs the package's bin from its cache under /tmp, so this one tmpfs allows exec.
    d run --rm --name gate2-faucet --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --tmpfs /tmp:rw,exec,size=512m --ulimit core=0 --init --pids-limit 256 --memory 1g --user 1000:1000 --network gate2-egress \
      -e HOME=/tmp -e npm_config_cache=/tmp/npm -e npm_config_ignore_scripts=true -e npm_config_update_notifier=false \
      "$NODE" npx -y "$FAUCET_PKG" "$addr" || die "faucet failed"
    note "faucet finished in $(( $(date +%s) - t0 )) s"
    done_stage faucet
  fi
  say "wait until a note is spendable (the daemon splits the coins into 4 notes first)"
  local t0; t0=$(date +%s)
  for _ in $(seq 1 120); do
    st=$(agent st status 2>/dev/null || true)
    if [ "$(field .result.spendable_notes <<<"$st")" -ge 2 ] 2>/dev/null; then
      echo "$st"; note "spendable after $(( $(date +%s) - t0 )) s of waiting"; done_stage fund; return
    fi
    printf '    [%s] %s\n' "$(now)" "$(jq -c .result <<<"$st" 2>/dev/null)"
    sleep 30
  done
  die "no spendable note after 60 min"
}

pay_until_done() { # pay_until_done <name> <url>: repeat the same request on not_accepted/fetch_failed with a txid
  local name=$1 url=$2 out code txid start; start=$(date +%s)
  for attempt in $(seq 1 40); do
    printf '    [%s] attempt %s: agent fetch %s\n' "$(now)" "$attempt" "$url"
    out=$(agent "$name-$attempt" fetch "$url" 2>&1 || true)
    echo "$out" | jq 'if .result.body_base64 then .result.body_base64 = "<omitted; see body_text>" else . end' 2>/dev/null || echo "$out"
    printf '    [%s] attempt %s returned after %s s\n' "$(now)" "$attempt" "$(( $(date +%s) - start ))"
    [ "$(field .ok <<<"$out")" = true ] && { echo "$out" > "$S/$name.json"; return 0; }
    code=$(field .error.code <<<"$out"); txid=$(field .error.txid <<<"$out")
    if [[ $code =~ ^(not_accepted|fetch_failed)$ ]] && [ -n "$txid" ] && [ $(( $(date +%s) - start )) -lt 1200 ]; then
      note "paid ($txid) but not delivered yet: repeat the same request (reuses the payment)"; continue
    fi
    echo "$out" > "$S/$name.json"; return 1
  done
  echo "$out" > "$S/$name.json"; return 1
}

stage_pay() {
  say "T1: the agent fetches https://$HOST/premium/report; zenvoyd pays CipherPay's challenge"
  local t0; t0=$(date +%s)
  date -u +%s > "$S/pay.start"
  pay_until_done pay "https://$HOST/premium/report" || die "paid fetch did not complete (see above)"
  local txid; txid=$(jq -r .result.payment.txid "$S/pay.json")
  echo "$txid" > "$S/txid"
  [ "$(jq -r .result.status "$S/pay.json")" = 200 ] && [ "$(jq -r .result.payment.settlement_success "$S/pay.json")" = true ] \
    && pass "HTTP 200, payment.txid $txid, settlement_success true ($(( $(date +%s) - t0 )) s from the first request)" \
    || die "not a settled 200"
  done_stage pay
}

stage_negatives() {
  say "T2: /rogue/report asks to be paid at another address (expect payee_mismatch, no transaction)"
  local out
  out=$(agent rogue fetch "https://$HOST/rogue/report" 2>&1 || true); echo "$out"
  [ "$(field .error.code <<<"$out")" = payee_mismatch ] && [ -z "$(field .error.txid <<<"$out")" ] \
    && pass "payee_mismatch, no txid" || die "rogue payee not refused as expected"
  local slog
  slog=$(d logs gate2-seller 2>&1) || die "docker logs failed; nothing checked"
  grep -q 'gate 2 seller listening' <<<"$slog" || die "seller log is empty or unreadable; nothing checked"
  grep '"/rogue/report"' <<<"$slog" | grep -q '"proof":true' \
    && die "a payment proof reached /rogue/report" || pass "no payment proof ever reached /rogue/report (seller log)"
  say "T3: /pricey/report asks 500,000 zats (cap 60,000; expect price_not_allowed)"
  out=$(agent pricey fetch "https://$HOST/pricey/report" 2>&1 || true); echo "$out"
  [ "$(field .error.code <<<"$out")" = price_not_allowed ] && [ -z "$(field .error.txid <<<"$out")" ] \
    && pass "price_not_allowed, no txid" || die "pricey not refused as expected"
  say "replay: the paid txid sent again by curl (tests CipherPay's txid consumption, not Zenvoy402)"
  local txid sig hdr; txid=$(cat "$S/txid")
  sig=$(jq -cn --arg t "$txid" '{x402Version: 2, payload: {txid: $t}}' | base64 -w0)
  hdr=$(probe 'read -r sig; cat > /tmp/ca.pem; curl -sS -m 30 --cacert /tmp/ca.pem -H "PAYMENT-SIGNATURE: $sig" -D - https://'"$HOST"'/premium/report' \
    < <(echo "$sig"; cat "$M/ca.pem"))
  grep -i '^HTTP/' <<<"$hdr"; tail -1 <<<"$hdr" | jq -c '{type, title, status}' 2>/dev/null || true
  grep -qi '^HTTP/[0-9.]* 402' <<<"$hdr" && grep -q payment-replayed <<<"$hdr" \
    && pass "replayed txid refused: 402 payment-replayed" || die "replay not refused"
  done_stage negatives
}

stage_deadline() {
  say "T5: deadline and reuse against the real middleware (/short/report, maxTimeoutSeconds 30, shim stopped)"
  cmd "docker stop gate2-shim"; d stop gate2-shim >/dev/null
  local out txid t0; t0=$(date +%s)
  out=$(agent short1 fetch "https://$HOST/short/report" 2>&1 || true); echo "$out"
  note "returned after $(( $(date +%s) - t0 )) s"
  txid=$(field .error.txid <<<"$out")
  cmd "docker start gate2-shim"; d start gate2-shim >/dev/null
  [ "$(field .error.code <<<"$out")" = not_accepted ] && [ -n "$txid" ] \
    && pass "not_accepted with txid $txid while the facilitator cannot see the chain" \
    || die "expected not_accepted with a txid"
  echo "$txid" > "$S/short.txid"
  say "repeat the same request with the shim back: must reuse $txid, not pay again"
  pay_until_done short "https://$HOST/short/report" || die "short retry did not complete"
  [ "$(jq -r .result.payment.txid "$S/short.json")" = "$txid" ] \
    && pass "delivered with the same txid; no second payment" || die "the retry paid again"
  done_stage deadline
}

stage_evidence() {
  say "evidence"
  local txid; txid=$(cat "$S/txid")
  note "paid txid: $txid"
  note "shim answers for the paid txid:"
  d logs gate2-shim 2>&1 | grep -F "$txid" | sed 's/^/      /'
  note "shim calls to /v1/blocks (expected none):"
  d logs gate2-shim 2>&1 | grep -c 'route="blocks"' | sed 's/^/      /' || true
  note "seller request log:"
  d logs gate2-seller 2>&1 | sed 's/^/      /'
  note "facilitator log lines mentioning x402 or the txid:"
  d logs gate2-fac 2>&1 | grep -iE "x402|$txid|decrypt" | sed 's/^/      /' || true
  note "facilitator x402 history (GET /api/merchants/me/x402/history):"
  fac_api GET /api/merchants/me/x402/history </dev/null | head -n -1 | jq . | sed 's/^/      /'
  note "daemon log lines for payments (JSON, info):"
  d logs gate2-zenvoyd 2>&1 | grep -iE "pay|broadcast|guard|txid" | sed 's/^/      /' | tail -40
  say "network checks (T7)"
  note "gate2-int Internal=$(d network inspect gate2-int --format '{{.Internal}}'); gate2-egress Internal=$(d network inspect gate2-egress --format '{{.Internal}}')"
  d exec gate2-fac curl -sS -m 8 -o /dev/null https://testnet.zec.rocks/ 2>&1 | sed 's/^/      facilitator -> testnet.zec.rocks: /' || true
  d exec gate2-fac curl -sS -m 8 -o /dev/null https://1.1.1.1/ 2>&1 | sed 's/^/      facilitator -> 1.1.1.1: /' || true
  d exec gate2-fac getent hosts api.testnet.zecblock.com 2>&1 | sed 's/^/      facilitator DNS api.testnet.zecblock.com: /' \
    || note "facilitator DNS api.testnet.zecblock.com: no answer"
  probe "curl -sS -m 5 -o /dev/null http://$HOST:3080/api/x402/supported" 2>&1 | sed 's/^/      other container -> '"$HOST"':3080: /' || true
  say "block height of the paid transaction (from the shim's lightwalletd lookup)"
  local h; h=$(d logs gate2-shim 2>&1 | grep -F "$txid" | grep -oE 'mined=Some\([0-9]+\)' | tail -1 | grep -oE '[0-9]+' || true)
  note "mined at height: ${h:-unknown}"; echo "${h:-}" > "$S/height"
  done_stage evidence
}

stage_report() {
  say "assemble the transcript and scan it for secrets"
  local out="$S/report.txt" bad=0 i=0 rc f
  [ -s "$PASSFILE" ] && [ -s "$M/api-key" ] || die "secret files missing; nothing to scan against"
  cp "$T" "$out"
  [ -s "$out" ] || die "transcript copy is empty"
  # Note: this stage's own PASS line is printed after the copy, so it is not in report.txt.
  for f in "$PASSFILE" "$M/api-key"; do
    grep -qF -f "$f" "$out" && rc=0 || rc=$?
    case "$rc" in 0) echo "FOUND: a secret from $(basename "$f")"; bad=1 ;; 1) ;; *) die "grep failed (exit $rc)" ;; esac
  done
  # Findings are reported by number, so this output never contains the patterns.
  for p in cpay_sk_ cpay_dash_ whsec_ uviewtest 'PRIVATE KEY'; do
    i=$((i + 1))
    grep -qF "$p" "$out" && rc=0 || rc=$?
    case "$rc" in 0) echo "FOUND: secret pattern #$i"; bad=1 ;; 1) ;; *) die "grep failed (exit $rc)" ;; esac
  done
  [ "$bad" = 0 ] && pass "transcript has no passphrase, API key, dashboard token, webhook secret, viewing key or private key" \
    || die "secrets scan failed; transcript not usable"
  note "transcript at $out"
  done_stage report
}

stage_watch() {
  say "mempool/block watcher (DEMO ONLY): gate2-egress only, same lightwalletd as zenvoyd and the shim"
  exists network gate2-egress || die "no gate2-egress network: run the facilitator stage first"
  if ! exists container gate2-watch; then
    cmd "docker run -d --name gate2-watch --network gate2-egress --entrypoint /usr/local/bin/zenvoy-gate2-watch $IMG_TOOLS"
    d run -d --name gate2-watch "${HARD[@]}" --pids-limit 64 --memory 256m --network gate2-egress \
      --entrypoint /usr/local/bin/zenvoy-gate2-watch "$IMG_TOOLS" >/dev/null
  fi
  local ok=""
  for _ in $(seq 1 30); do d logs gate2-watch 2>&1 | grep -q '"event":"tip-start"' && { ok=1; break; }; sleep 2; done
  [ -n "$ok" ] || { d logs --tail 20 gate2-watch 2>&1; die "watcher did not read the chain tip"; }
  d logs gate2-watch 2>&1 | grep -E '"event":"(start|tip-start)"' | sed 's/^/    /'
  pass "watcher reads the tip and the mempool stream from testnet.zec.rocks"
  done_stage watch
}

lat_attempt() { # lat_attempt <container name> <url>: one agent fetch in a named container (kept for docker inspect)
  local n=$1 url=$2
  timeout 1100 "$DOCKER" run --name "$n" "${HARD[@]}" --pids-limit 64 --memory 256m \
    --user 10001:10500 --network none -v gate2-zenvoy-sock:/run/zenvoy \
    --entrypoint /usr/local/bin/zenvoyd "$IMG_ZENVOYD" --socket /run/zenvoy/zenvoyd.sock agent fetch "$url" </dev/null
}

lat_meta() { # lat_meta <dir>: machine, network, endpoint, commits and caveats for latency_report.py
  local L=$1 cpu dock
  cpu="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //'), $(nproc) logical CPUs on the host"
  dock=$(d info --format 'Docker {{.ServerVersion}} on {{.OperatingSystem}} ({{.KernelVersion}}), {{.NCPU}} CPUs and {{.MemTotal}} bytes for containers')
  jq -n --arg started "$(cat "$L/started")" --arg finished "$(cat "$L/finished")" \
    --argjson n "${LAT_N:-20}" --argjson gap "${LAT_MAX_GAP:-25}" --arg cpu "$cpu" --arg dock "$dock" \
    --arg zsha "$ZENVOYD_SHA" --arg tsha "$TOOLS_SHA" --arg api "$CIPHERPAY_API_SHA" --arg x402 "$CIPHERPAY_X402_SHA" \
    --argjson price "$PRICE_ZATS" --argjson budget "$DAILY_BUDGET" --arg rsha "$(git -C "$REPO" rev-parse HEAD)" '{
    run_started_utc: $started, run_finished_utc: $finished, n_requested: $n, max_gap_s: $gap,
    network: "testnet", lightwalletd: "https://testnet.zec.rocks:443",
    price_zats: $price, daily_budget_zats: $budget,
    zenvoyd_sha: $zsha, tools_sha: $tsha, report_sha: $rsha, cipherpay_api_sha: $api, cipherpay_x402_sha: $x402,
    machine: {cpu: $cpu, docker: $dock},
    clock: "Docker VM clock for every timestamp: container log lines (zenvoyd, seller, shim, watcher) and docker inspect StartedAt/FinishedAt of the agent containers",
    definitions: {
      t0: "agent container started (docker inspect StartedAt of the first attempt); the agent CLI sends pay_and_fetch at once",
      t1: "zenvoyd log: guard approved; reservation recorded",
      t2: "t3 minus broadcast_ms from the zenvoyd service line (prove and sign done, broadcast call starts)",
      t3: "zenvoyd service log: payment broadcast (written after lightwalletd accepted the transaction)",
      t4: "watcher: first time the txid arrived on GetMempoolStream",
      t5: "watcher: first GetLatestBlock poll (1 s) that returned a tip at or above the first block containing the txid",
      t6: "seller log: arrival of the facilitator answer with success=true to the middleware settle call for this txid (the facilitator decision, as the seller sees it)",
      t7: "zenvoyd log: merchant accepted payment (HTTP 200 received; the agent gets it right after, see agent_exit_ms)"
    },
    does_not_show: [
      "One machine, one lightwalletd endpoint (testnet.zec.rocks) and one time window on testnet. Mainnet block production, mempool load and propagation differ; nothing here is a mainnet number.",
      "t4 and t5 are one watcher on one lightwalletd endpoint. When other servers, nodes or a real seller saw the transaction is not measured. The endpoint tip can advance in steps of several blocks (context.block_seen_interval_ms; its minimum is the shortest step seen), so t5 includes that endpoint lag on top of the 1 s poll.",
      "The shim, which asks GetTransaction for the txid, can learn of the block before the tip poll of the watcher does (compare runs[].shim.first_mined_seen_ms with t5), but the facilitator still counted 0 confirmations until the tip caught up (the gate 2 rule: no confirmation for a block above the tip).",
      "t6 is not the earliest moment a facilitator could decide: cipherpay-api decides only when the middleware asks (each zenvoyd retry, about every 5 s) and requires 1 confirmation through our shim, so t6 measures this request-driven, 1-confirmation pipeline.",
      "Accepting a payment at mempool sight (0 confirmations) was not tested. t3 -> t4 shows what a mempool-watching facilitator could see, not that accepting it is safe (double-spend window).",
      "Runs were sequential, one payment at a time: no concurrent payments and no note contention.",
      "t0 is the agent container start, so it includes the agent CLI start but no agent-side (LLM) time.",
      "All timestamps use the Docker VM clock under Docker Desktop on WSL2. Intervals are on one clock; the absolute UTC values may be offset from true time.",
      "The facilitator trusts our shim for the chain view (the gate 2 caveat): this is not CipherPay hosted infrastructure, and the facilitator does not check that served bytes hash to the txid.",
      "Clearnet only: zenvoyd ran without --tor. Payment time over Tor (lightwalletd and the merchant through Arti) was not measured.",
      "Buyer, seller and facilitator were containers on one host, with the facilitator on the loopback of the seller: there is no network distance between zenvoyd and the seller or between the seller and the facilitator. A real seller adds that, and a hosted facilitator has its own chain source and delays; neither is in these numbers.",
      "zenvoyd broadcast to the same endpoint the watcher reads, so t3 -> t4 is that endpoint showing its own mempool. Propagation to another node or server is not in it.",
      "Block spacing in this window was a median 8 s by header time (mean about 11 s over 88 gaps), under the 25 s target. The wait for a block at target spacing, or in a slower window, is expected to be longer and was not measured. One window of about 16 minutes does not show how block times vary across hours or days.",
      "Small sample: n is at most 20, and the p90 of 20 values is the 18th."
    ]}' > "$L/meta.json"
}

stage_latency() {
  local n=${LAT_N:-20} maxgap=${LAT_MAX_GAP:-25} first=${LAT_FIRST:-1} L=$S/lat url="https://$HOST/premium/report"
  [[ $n =~ ^[0-9]+$ && $maxgap =~ ^[0-9]+$ && $first =~ ^[0-9]+$ ]] || die "LAT_N, LAT_MAX_GAP and LAT_FIRST must be numbers"
  have_stage watch || die "start the watcher (stage watch) before paying"
  mkdir -p "$L"; chmod 700 "$L"
  if [ "${LAT_REPORT_ONLY:-0}" != 1 ]; then
    say "payment time baseline: runs $first..$n to $url, sequential, random 0..$maxgap s pause before each"
    if [ "$first" = 1 ]; then date -u +%Y-%m-%dT%H:%M:%SZ > "$L/started"; : > "$L/runs.jsonl"; fi
    local i a c out times st fi ec code txid okf attempts ok gap status settled fails=0
    for i in $(seq "$first" "$n"); do
      gap=$(( RANDOM % (maxgap + 1) )); sleep "$gap"
      attempts='[]'; ok=""; txid=""; out=""
      for a in $(seq 1 10); do
        c="gate2-lat-$i-$a"
        out=$(lat_attempt "$c" "$url" 2>&1 || true)
        times=$(d inspect "$c" --format '{{.State.StartedAt}} {{.State.FinishedAt}} {{.State.ExitCode}}') || die "docker inspect $c failed"
        d rm -f "$c" >/dev/null
        read -r st fi ec <<<"$times"
        okf=$(field .ok <<<"$out"); code=$(field .error.code <<<"$out")
        txid=$(field .result.payment.txid <<<"$out"); [ -n "$txid" ] || txid=$(field .error.txid <<<"$out")
        attempts=$(jq -c --arg s "$st" --arg f "$fi" --arg e "$ec" --arg c "$code" --arg t "$txid" --arg ok "$okf" \
          '. + [{started: $s, finished: $f, exit: ($e | tonumber? // null), ok: ($ok == "true"),
                 error_code: (if $c == "" then null else $c end), txid: (if $t == "" then null else $t end)}]' <<<"$attempts")
        [ "$okf" = true ] && { ok=1; break; }
        if [[ $code =~ ^(not_accepted|fetch_failed)$ ]] && [ -n "$txid" ]; then
          note "run $i attempt $a: paid ($txid), not delivered yet: same request again (reuses the payment)"; continue
        fi
        break
      done
      status=$(field .result.status <<<"$out"); settled=$(field .result.payment.settlement_success <<<"$out")
      jq -cn --argjson i "$i" --argjson g "$gap" --argjson a "$attempts" --arg t "$txid" --arg s "$status" --arg ss "$settled" \
        '{run: $i, gap_s: $g, attempts: $a, txid: (if $t == "" then null else $t end),
          status: ($s | tonumber? // null), settlement_success: ($ss == "true")}' >> "$L/runs.jsonl"
      if [ -n "$ok" ] && [ "$status" = 200 ] && [ "$settled" = true ]; then
        printf '    [%s] run %s/%s: pause %s s, 200, settlement_success true, txid %s, %s attempt(s)\n' "$(now)" "$i" "$n" "$gap" "$txid" "$a"
        fails=0
      else
        printf '    [%s] run %s/%s: FAILED: %s\n' "$(now)" "$i" "$n" "$(jq -c '.error // {status: .result.status}' <<<"$out" 2>/dev/null || echo "$out" | head -c 300)"
        fails=$((fails + 1))
        [ "$fails" -lt 3 ] || { date -u +%Y-%m-%dT%H:%M:%SZ > "$L/finished"; die "three failed runs in a row; stop (network stall or funds?)"; }
      fi
    done
    date -u +%Y-%m-%dT%H:%M:%SZ > "$L/finished"
    sleep 5   # let the watcher and the seller flush their last lines
  fi
  say "collect logs and join them (latency_report.py)"
  d logs gate2-zenvoyd > "$L/zenvoyd.log" 2>&1 || die "docker logs gate2-zenvoyd failed"
  d logs gate2-seller > "$L/seller.log" 2>&1 || die "docker logs gate2-seller failed"
  d logs gate2-watch > "$L/watch.log" 2>&1 || die "docker logs gate2-watch failed"
  d logs gate2-shim > "$L/shim.log" 2>&1 || die "docker logs gate2-shim failed"
  lat_meta "$L"
  python3 -I "$HERE/latency_report.py" "$L" "$L/e2e-payment-time.json" "$L/e2e-payment-time.md" || die "latency_report.py failed"
  local f rc p
  for f in "$L/e2e-payment-time.json" "$L/e2e-payment-time.md"; do
    for p in "$PASSFILE" "$M/api-key"; do
      grep -qF -f "$p" "$f" && rc=0 || rc=$?
      [ "$rc" = 1 ] || die "secret scan of $(basename "$f") failed (grep exit $rc)"
    done
    for p in cpay_sk_ cpay_dash_ whsec_ uviewtest 'PRIVATE KEY'; do
      grep -qF "$p" "$f" && die "a secret pattern is in $(basename "$f")" || true
    done
  done
  pass "results have no passphrase, API key, dashboard token, webhook secret, viewing key or private key"
  sed -n '/^## Headline/,/^## Per run/p' "$L/e2e-payment-time.md" | head -n -1
  note "results: $L/e2e-payment-time.json and .md (copy them out before cleanup)"
  done_stage latency
}

stage_cleanup() {
  say "cleanup: only gate2-* objects"
  # The state dir holds the only copy of the throwaway wallet's passphrase, so it is removed only
  # after docker answered every listing and no gate2-* object is left.
  local c names failed=0 left
  local kept="state dir $S kept (it holds the passphrase for the wallet still in the gate2 volumes)"
  names=$(d ps -a --format '{{.Names}}') || die "docker ps failed; $kept"
  for c in $(grep -E '^gate2-' <<<"$names" || true); do d rm -f "$c" >/dev/null && note "removed container $c" || failed=1; done
  names=$(d network ls --format '{{.Name}}') || die "docker network ls failed; $kept"
  for c in $(grep -E '^gate2-' <<<"$names" || true); do d network rm "$c" >/dev/null && note "removed network $c" || failed=1; done
  names=$(d volume ls --format '{{.Name}}') || die "docker volume ls failed; $kept"
  for c in $(grep -E '^gate2-' <<<"$names" || true); do d volume rm "$c" >/dev/null && note "removed volume $c" || failed=1; done
  names=$(d images --format '{{.Repository}}:{{.Tag}}') || die "docker images failed; $kept"
  for c in $(grep -E '^gate2-' <<<"$names" || true); do d rmi "$c" >/dev/null && note "removed image $c" || failed=1; done
  [ "$failed" = 0 ] || die "a docker removal failed; $kept"
  left=$( { d ps -a --format '{{.Names}}' && d network ls --format '{{.Name}}' \
            && d volume ls --format '{{.Name}}' && d images --format '{{.Repository}}'; } ) \
    || die "docker failed on the final listing; $kept"
  ! grep -qE '^gate2-' <<<"$left" || die "gate2-* objects remain; $kept"
  if [ "${GATE2_KEEP_STATE:-0}" = 1 ]; then
    note "state dir $S kept (GATE2_KEEP_STATE=1); it holds the passphrase and keys: rm -rf it when done"
  elif [ -e "$OWN" ]; then
    rm -rf "$S" && note "removed state dir $S (passphrase, API key, merchant keys, transcript copy)"
  else
    die "state dir $S has no $(basename "$OWN") mark; not removed"
  fi
}

STAGES="preflight build keys facilitator register addrcheck seller wallet daemon watch fund pay latency negatives deadline evidence report cleanup"

run_stage() { # each stage runs in its own bash process, so `set -e` holds inside it
  local s=$1 t0 rc
  [[ " $STAGES " == *" $s "* ]] || die "unknown stage $s"
  t0=$(date +%s)
  set +e
  GATE2_STATE=$S DOCKER=$DOCKER ZENVOYD_SHA=$ZENVOYD_SHA TOOLS_SHA=$TOOLS_SHA GATE2_DAILY_BUDGET=$DAILY_BUDGET \
    bash "$0" __stage "$s" 2>&1 | tee -a "$T"
  rc=${PIPESTATUS[0]}
  set -e
  if [ -d "$S" ]; then
    printf '    (stage %s: %s s, exit %s)\n' "$s" "$(( $(date +%s) - t0 ))" "$rc" | tee -a "$T"
  else
    printf '    (stage %s: %s s, exit %s)\n' "$s" "$(( $(date +%s) - t0 ))" "$rc"
  fi
  return "$rc"
}

main() {
  [ $# -ge 1 ] || { sed -n '2,29p' "$0"; exit 2; }
  if [ "$1" = __stage ]; then "stage_$2"; exit; fi
  for s in "$@"; do
    if [ "$s" = all ]; then
      for x in preflight build keys facilitator register addrcheck seller wallet daemon fund pay negatives evidence report; do
        have_stage "$x" && [ "$x" != evidence ] && [ "$x" != report ] && continue
        run_stage "$x"
      done
    else
      run_stage "$s"
    fi
  done
}
main "$@"
