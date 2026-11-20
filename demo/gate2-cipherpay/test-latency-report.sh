#!/usr/bin/env bash
# DEMO ONLY. Tests latency_report.py on fixed log lines in the formats the gate 2 run produced
# (zenvoyd JSON with a redacted txid tag, the seller's request and facilitator lines, the shim's
# tracing lines, the watcher's events). No docker, no network. Exit code = number of failures.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
F=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; F=$((F+1)); }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }

TX=5328146d8778da42d8977e830b7d1a75e883746c4d2d831d646f909106749c08
OTHER=b0150d334a1101b4dfaa4e617c0bf61ce9e66a158cf58c3e611d4b5b4d96a085

cat > "$W/runs.jsonl" <<EOF
{"run":1,"gap_s":3,"attempts":[{"started":"2026-11-20T01:15:15.400123456Z","finished":"2026-11-20T01:15:55.100000000Z","exit":0,"ok":true,"error_code":null,"txid":"$TX"}],"txid":"$TX","status":200,"settlement_success":true}
EOF
cat > "$W/zenvoyd.log" <<'EOF'
{"timestamp":"2026-11-20T01:15:10.000000Z","level":"INFO","fields":{"message":"guard approved; reservation recorded","id":2,"zats":"<redacted>","host":"<redacted>"},"target":"zenvoyd::flow"}
{"timestamp":"2026-11-20T01:15:15.931178Z","level":"INFO","fields":{"message":"guard approved; reservation recorded","id":3,"zats":"<redacted>","host":"<redacted>"},"target":"zenvoyd::flow"}
{"timestamp":"2026-11-20T01:15:18.000000Z","level":"INFO","fields":{"message":"split broadcast","txid":"<redacted:0000beef>","prove_sign_ms":5621},"target":"zenvoyd::service"}
{"timestamp":"2026-11-20T01:15:20.975631Z","level":"INFO","fields":{"message":"payment broadcast","txid":"<redacted:1a2b3c4d>","prove_sign_ms":2822,"broadcast_ms":379},"target":"zenvoyd::service"}
{"timestamp":"2026-11-20T01:15:20.983175Z","level":"INFO","fields":{"message":"payment broadcast","txid":"<redacted:1a2b3c4d>","zats":"<redacted>","host":"<redacted>"},"target":"zenvoyd::flow"}
{"timestamp":"2026-11-20T01:15:54.937400Z","level":"INFO","fields":{"message":"merchant accepted payment","txid":"<redacted:1a2b3c4d>","status":200},"target":"zenvoyd::flow"}
EOF
cat > "$W/seller.log" <<EOF
{"t":"2026-11-20T01:15:15.923Z","method":"GET","path":"/premium/report","proof":false,"status":402,"ms":33}
{"t":"2026-11-20T01:15:21.630Z","t_ms":1795137321630,"event":"facilitator","path":"/api/x402/v2/settle","txid":"$TX","http":200,"ms":600,"success":false,"errorReason":"payment_not_confirmed"}
{"t":"2026-11-20T01:15:50.000Z","t_ms":1795137350000,"event":"facilitator","path":"/api/x402/v2/settle","txid":"$OTHER","http":200,"ms":500,"success":true}
{"t":"2026-11-20T01:15:54.910Z","t_ms":1795137354910,"event":"facilitator","path":"/api/x402/v2/settle","txid":"$TX","http":200,"ms":800,"success":true}
{"t":"2026-11-20T01:15:54.937Z","method":"GET","path":"/premium/report","proof":true,"status":200,"ms":835}
EOF
cat > "$W/shim.log" <<EOF
2026-11-20T01:15:21.611583Z  INFO zenvoy_gate2_shim: shim answer route="transaction" txid="$TX" mined=None tip=4641056 confirmations=0 status=200
2026-11-20T01:15:43.360762Z  INFO zenvoy_gate2_shim: shim answer route="transaction" txid="$TX" mined=Some(4641057) tip=4641056 confirmations=0 status=200
2026-11-20T01:15:54.531589Z  INFO zenvoy_gate2_shim: shim answer route="transaction" txid="$TX" mined=Some(4641057) tip=4641057 confirmations=1 status=200
EOF
cat > "$W/watch.log" <<EOF
{"event":"tip-start","height":4641055,"t":"2026-11-20T01:15:00.000Z","t_ms":1795137300000}
{"event":"block","height":4641056,"hash":"00aa","block_time":1795137300,"fetched_ms":1795137301100,"tip":4641056,"txids":["$OTHER"],"t":"2026-11-20T01:15:01.000Z","t_ms":1795137301000}
{"event":"mempool","txid":"$TX","bytes":9166,"tip":4641056,"t":"2026-11-20T01:15:21.475Z","t_ms":1795137321475}
{"event":"mempool","txid":"$TX","bytes":9166,"tip":4641056,"t":"2026-11-20T01:15:30.000Z","t_ms":1795137330000}
{"event":"block","height":4641057,"hash":"00bb","block_time":1795137325,"fetched_ms":1795137343500,"tip":4641057,"txids":["c0ffee","$TX"],"t":"2026-11-20T01:15:43.300Z","t_ms":1795137343300}
EOF
cat > "$W/meta.json" <<'EOF'
{"run_started_utc":"2026-11-20T01:15:00Z","run_finished_utc":"2026-11-20T01:16:00Z","n_requested":1,"max_gap_s":25,
 "network":"testnet","lightwalletd":"https://testnet.zec.rocks:443","zenvoyd_sha":"z","tools_sha":"t",
 "cipherpay_api_sha":"0f2f1fa28728197a821b566eff0ee0219a98c7e7","cipherpay_x402_sha":"f9b944af37cd7cdf6288929bcac323fc2390f795",
 "machine":{"cpu":"cpu","docker":"docker"},"does_not_show":["fixture"]}
EOF

python3 -I "$HERE/latency_report.py" "$W" "$W/out.json" "$W/out.md" || { bad "latency_report.py exits 0"; exit 1; }
j() { jq -r "$1" "$W/out.json"; }
eq "t0 is the agent container start, ms precision" "$(j '.runs[0].timestamps_utc.t0')" "2026-11-20T01:15:15.400Z"
eq "t1 is the guard line inside the run window, not an earlier one" "$(j '.runs[0].timestamps_utc.t1')" "2026-11-20T01:15:15.931Z"
eq "t3 is the service broadcast line, not the split" "$(j '.runs[0].timestamps_utc.t3')" "2026-11-20T01:15:20.975Z"
eq "t2 = t3 - broadcast_ms" "$(j '.runs[0].intervals_ms.t2_t3')" "379"
eq "t4 is the first mempool sighting" "$(j '.runs[0].timestamps_utc.t4')" "2026-11-20T01:15:21.475Z"
eq "t5 is the first block with the txid" "$(j '.runs[0].watcher.block.height')" "4641057"
eq "t3 -> t5" "$(j '.runs[0].intervals_ms.t3_t5')" "22325"
eq "t6 is this txid's first success, not another txid's" "$(j '.runs[0].timestamps_utc.t6')" "2026-11-20T01:15:54.910Z"
eq "t3 -> t6" "$(j '.runs[0].intervals_ms.t3_t6')" "33935"
eq "t7 is merchant accepted with the same tag" "$(j '.runs[0].timestamps_utc.t7')" "2026-11-20T01:15:54.937Z"
eq "tags link flow and service lines" "$(j '.runs[0].zenvoyd.tags_match')" "true"
eq "facilitator answers for this txid only" "$(j '.runs[0].facilitator.answers | length')" "2"
eq "shim first confirmation" "$(j '.runs[0].shim.first_confirmations_1_ms')" "1795137354531"
eq "summary carries t3 -> t6" "$(j '.summary.t3_t6.median_ms')" "33935"
eq "p90 of one value is that value" "$(j '.summary.t3_t4.p90_ms')" "500"
eq "every block seen is listed with its first-seen time" "$(j '[.blocks[] | .height] | join(",")')" "4641056,4641057"
grep -q '^| t3 -> t6 |' "$W/out.md" && ok "markdown has the facilitator row" || bad "markdown has the facilitator row"
printf '%s failure(s)\n' "$F"
exit "$F"
