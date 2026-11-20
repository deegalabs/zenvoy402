#!/usr/bin/env python3
"""DEMO ONLY: join the logs of a `run.sh latency` stage into the payment time results.

    python3 -I latency_report.py <lat dir> <out.json> <out.md>

<lat dir> holds what the stage collected: runs.jsonl (one line per paid request, with the agent
container's start/finish times from docker inspect), zenvoyd.log (docker logs of gate2-zenvoyd,
JSON lines), seller.log (docker logs of gate2-seller), watch.log (docker logs of gate2-watch),
shim.log (docker logs of gate2-shim) and meta.json (machine, network, endpoint, commits).

Every timestamp comes from one clock: the Docker VM's (container logs and docker's own
StartedAt/FinishedAt). Standard library only.
"""

import json
import math
import re
import sys
from datetime import datetime, timezone

INTERVALS = [
    ("t0_t1", "t0", "t1", "agent call to guard approved (402 fetched, parsed, guard)"),
    ("t1_t2", "t1", "t2", "guard approved to tx built (wallet sync, prove, sign)"),
    ("t2_t3", "t2", "t3", "broadcast call (lightwalletd SendTransaction)"),
    ("t0_t3", "t0", "t3", "agent call to broadcast accepted"),
    ("t3_t4", "t3", "t4", "broadcast to seen in mempool (watcher)"),
    ("t3_t5", "t3", "t5", "broadcast to first block containing the tx seen (watcher)"),
    ("t3_t6", "t3", "t6", "broadcast to facilitator decision (first settle success)"),
    ("t5_t6", "t5", "t6", "block seen to facilitator decision"),
    ("t6_t7", "t6", "t7", "facilitator decision to 200 at zenvoyd"),
    ("t3_t7", "t3", "t7", "broadcast to 200 at zenvoyd (what the agent waits after paying)"),
    ("t0_t7", "t0", "t7", "end to end: agent call to 200 at zenvoyd"),
]

HEADLINE = [
    ("t3_t6", "t3 -> t6: facilitator decides the payment is good (seller sees it)"),
    ("t3_t4", "t3 -> t4: seen in the mempool (watcher)"),
    ("t3_t5", "t3 -> t5: first block with the tx seen (watcher)"),
]


def ms(iso):
    """ISO 8601 UTC (any fraction length, Z suffix) to Unix milliseconds."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$", iso.strip())
    if not m:
        raise ValueError(f"not a UTC timestamp: {iso!r}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    frac = (m.group(2) or "0")[:3].ljust(3, "0")
    return int(base.timestamp()) * 1000 + int(frac)


def iso(t):
    if t is None:
        return None
    return datetime.fromtimestamp(t / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t % 1000:03d}Z"


def jsonl(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def stats(values):
    v = sorted(x for x in values if x is not None)
    n = len(v)
    if n == 0:
        return {"n": 0}
    mid = n // 2
    median = v[mid] if n % 2 else (v[mid - 1] + v[mid]) / 2
    p90 = v[max(0, math.ceil(0.9 * n) - 1)]  # nearest rank
    return {"n": n, "median_ms": median, "p90_ms": p90, "min_ms": v[0], "max_ms": v[-1]}


def zenvoyd_events(lines):
    ev = []
    for r in lines:
        f = r.get("fields") or {}
        try:
            t = ms(r["timestamp"])
        except (KeyError, ValueError):
            continue
        ev.append({"t": t, "msg": f.get("message", ""), "target": r.get("target", ""), "f": f})
    return ev


def shim_events(path):
    out = []
    pat = re.compile(r'^(\S+Z)\s+INFO .*route="transaction" txid="([0-9a-f]{64})" mined=(None|Some\((\d+)\)) tip=(\d+) confirmations=(\d+)')
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = pat.match(line.strip())
            if m:
                out.append({"t": ms(m.group(1)), "txid": m.group(2), "mined": int(m.group(4)) if m.group(4) else None,
                            "tip": int(m.group(5)), "conf": int(m.group(6))})
    return out


def build(d):
    runs = jsonl(f"{d}/runs.jsonl")
    zv = zenvoyd_events(jsonl(f"{d}/zenvoyd.log"))
    seller = jsonl(f"{d}/seller.log")
    watch = jsonl(f"{d}/watch.log")
    shim = shim_events(f"{d}/shim.log")
    with open(f"{d}/meta.json", encoding="utf-8") as f:
        meta = json.load(f)

    mempool = {}
    blocks = []
    for e in watch:
        if e.get("event") == "mempool" and e.get("txid") not in mempool:
            mempool[e["txid"]] = e
        elif e.get("event") == "block":
            blocks.append(e)
    first_block = {}
    for b in sorted(blocks, key=lambda b: (b["t_ms"], b["height"])):
        for tx in b.get("txids", []):
            first_block.setdefault(tx, b)

    out_runs = []
    for r in runs:
        attempts = r.get("attempts", [])
        if not attempts:
            continue
        lo = ms(attempts[0]["started"])
        hi = ms(attempts[-1]["finished"]) + 1
        txid = r.get("txid")
        win = [e for e in zv if lo <= e["t"] <= hi]
        guard = next((e for e in win if e["msg"] == "guard approved; reservation recorded"), None)
        sent = next((e for e in win if e["msg"] == "payment broadcast" and "prove_sign_ms" in e["f"]), None)
        tag = sent["f"].get("txid") if sent else None
        flow_sent = next((e for e in win if e["msg"] == "payment broadcast" and "prove_sign_ms" not in e["f"]), None)
        accepted = next((e for e in win if e["msg"] == "merchant accepted payment"
                         and (tag is None or e["f"].get("txid") == tag)), None)
        reused = sum(1 for e in win if e["msg"] == "reusing pending payment for the same request")
        broadcasts = sum(1 for e in win if e["msg"] == "payment broadcast" and "prove_sign_ms" in e["f"])

        t = {"t0": lo, "t1": guard["t"] if guard else None}
        if sent:
            t["t3"] = sent["t"]
            t["t2"] = sent["t"] - int(sent["f"].get("broadcast_ms", 0))
        else:
            t["t2"] = t["t3"] = None
        mp = mempool.get(txid)
        blk = first_block.get(txid)
        t["t4"] = mp["t_ms"] if mp else None
        t["t5"] = blk["t_ms"] if blk else None
        fac = [s for s in seller if s.get("event") == "facilitator" and s.get("txid") == txid]
        fac_ok = next((s for s in fac if s.get("success") is True), None)
        t["t6"] = fac_ok["t_ms"] if fac_ok else None
        t["t7"] = accepted["t"] if accepted else None
        sh = [s for s in shim if s["txid"] == txid]
        sh_mined = next((s for s in sh if s["mined"] is not None), None)
        sh_conf = next((s for s in sh if s["conf"] >= 1), None)
        served = [s for s in seller if s.get("path") == "/premium/report" and s.get("status") == 200
                  and lo <= ms(s["t"]) <= hi]

        out_runs.append({
            "run": r["run"],
            "gap_before_s": r.get("gap_s"),
            "txid": txid,
            "status": r.get("status"),
            "settlement_success": r.get("settlement_success"),
            "agent_attempts": attempts,
            "zenvoyd": {
                "txid_tag": tag,
                "tags_match": bool(tag and flow_sent and accepted and flow_sent["f"].get("txid") == tag == accepted["f"].get("txid")),
                "prove_sign_ms": sent["f"].get("prove_sign_ms") if sent else None,
                "broadcast_ms": sent["f"].get("broadcast_ms") if sent else None,
                "broadcasts_in_window": broadcasts,
                "reuse_lines_in_window": reused,
            },
            "timestamps_ms": t,
            "timestamps_utc": {k: iso(v) for k, v in t.items()},
            "agent_exit_ms": ms(attempts[-1]["finished"]),
            "watcher": {
                "mempool_first_seen": mp,
                "block": {k: blk[k] for k in ("height", "hash", "block_time", "t_ms", "t", "fetched_ms", "tip")} if blk else None,
            },
            "facilitator": {
                "answers": [{k: s.get(k) for k in ("t", "t_ms", "path", "http", "success", "ms", "errorReason", "invalidReason")} for s in fac],
                "first_success": fac_ok and {k: fac_ok.get(k) for k in ("t", "t_ms", "path", "http", "ms")},
            },
            "shim": {
                "first_mined_seen_ms": sh_mined["t"] if sh_mined else None,
                "mined_height": sh_mined["mined"] if sh_mined else None,
                "first_confirmations_1_ms": sh_conf["t"] if sh_conf else None,
                "lookups": len(sh),
            },
            "seller_200_ms": ms(served[0]["t"]) if served else None,
            "intervals_ms": {
                key: (t[b] - t[a]) if t.get(a) is not None and t.get(b) is not None else None
                for key, a, b, _ in INTERVALS
            },
        })

    summary = {key: dict(stats([r["intervals_ms"][key] for r in out_runs]), what=desc) for key, _, _, desc in INTERVALS}
    extra = {
        "prove_sign_ms": stats([r["zenvoyd"]["prove_sign_ms"] for r in out_runs]),
        "t3_to_shim_first_mined_seen": stats([(r["shim"]["first_mined_seen_ms"] - r["timestamps_ms"]["t3"])
                                              if r["shim"]["first_mined_seen_ms"] and r["timestamps_ms"]["t3"] else None for r in out_runs]),
    }
    # Block context: blocks first seen between the stage start and 60 s after its end.
    lo_w = ms(meta["run_started_utc"])
    hi_w = ms(meta["run_finished_utc"]) + 60_000
    in_window = [b for b in blocks if lo_w <= b["t_ms"] <= hi_w]
    hs = sorted({b["height"]: b for b in reversed(in_window)}.values(), key=lambda b: b["height"])
    gaps = [b2["block_time"] - b1["block_time"] for b1, b2 in zip(hs, hs[1:]) if b2["height"] == b1["height"] + 1]
    seen_gaps = [b2["t_ms"] - b1["t_ms"] for b1, b2 in zip(hs, hs[1:]) if b2["height"] == b1["height"] + 1 and b2["t_ms"] != b1["t_ms"]]
    heights = [r["watcher"]["block"]["height"] for r in out_runs if r["watcher"]["block"]]
    context = {
        "window_utc": [iso(lo_w), iso(hi_w)],
        "blocks_seen": len(hs),
        "height_range": [hs[0]["height"], hs[-1]["height"]] if hs else None,
        "block_header_time_interval_s": {k.replace("_ms", "_s"): v for k, v in stats(gaps).items()},
        "block_seen_interval_ms": stats(seen_gaps),
        "distinct_blocks_for_paid_txs": len(set(heights)),
        "paid_txs_with_a_block": len(heights),
        "tip_went_back_events": sum(1 for e in watch if e.get("event") == "tip-went-back"),
        "watcher_errors": sum(1 for e in watch if e.get("event") == "error"),
        "mempool_stream_reopens": sum(1 for e in watch if e.get("event") == "stream" and e.get("what") == "mempool-open"),
    }
    block_list = [{"height": b["height"], "hash": b["hash"], "block_time": b["block_time"], "t_ms": b["t_ms"],
                   "fetched_ms": b.get("fetched_ms"), "tx_count": len(b.get("txids", []))} for b in hs]
    return {"meta": meta, "summary": summary, "extra": extra, "context": context, "runs": out_runs,
            "blocks": block_list}


def after_run(res):
    """ " (H and above first seen after the last run)" when the block context reaches past the run."""
    end = ms(res["meta"]["run_finished_utc"])
    late = [b["height"] for b in res.get("blocks", []) if b["t_ms"] > end]
    return f" ({min(late)} and above first seen after the last run)" if late else ""


def fmt_s(v):
    return "-" if v is None else f"{v / 1000:.1f}"


def markdown(res, json_name):
    m = res["meta"]
    lines = [
        f"# End-to-end payment time on testnet: baseline ({m['run_started_utc'][:10]})",
        "",
        "Internal, testnet only. DEMO ONLY measurement on the gate 2 Docker setup (zenvoyd -> CipherPay's",
        "@cipherpay/x402 middleware -> self-hosted cipherpay-api facilitator -> our explorer shim over",
        f"lightwalletd), plus a mempool/block watcher on the same endpoint. Per-run timestamps: `{json_name}`",
        "(joined from the container logs, which are not in the repository).",
        "",
        f"- Runs: {len(res['runs'])} paid requests of {m['n_requested']} requested, sequential, a random 0-{m['max_gap_s']} s pause before each",
        f"- Network: {m['network']}; lightwalletd: {m['lightwalletd']} (zenvoyd, shim and watcher)",
        f"- Machine: {m['machine']['cpu']}, {m['machine']['docker']}",
        f"- zenvoyd commit {m['zenvoyd_sha']}; tools commit {m['tools_sha']} (watcher, shim and seller images);"
        + (f" JSON and tables written after the run by latency_report.py and run.sh as committed in {m['report_sha'][:7]};" if m.get("report_sha") else "")
        + f" cipherpay-api {m['cipherpay_api_sha'][:12]}, cipherpay-x402 {m['cipherpay_x402_sha'][:12]}",
        f"- Window: {m['run_started_utc']} to {m['run_finished_utc']}; block context until {res['context']['window_utc'][1]}"
        + " (60 s after the last run)"
        + (f", heights {res['context']['height_range'][0]} to {res['context']['height_range'][1]}" if res["context"]["height_range"] else "")
        + after_run(res),
        "",
        "Clock: one clock, the Docker VM's (container log timestamps and docker's StartedAt). t0 is the",
        "agent container's start, t1/t3/t7 zenvoyd log lines (taken from the run's time window, container",
        "start to finish; t3 and t7 carry the same txid tag; payment detail off),",
        "t2 = t3 - broadcast_ms, t4/t5 the watcher, t6 the seller's log of the facilitator's first",
        "settle answer with success=true for that txid.",
        "",
        "## Headline (seconds after broadcast accepted, t3)",
        "",
        "| Interval | n | median | p90 | min | max |",
        "|---|---|---|---|---|---|",
    ]
    for key, label in HEADLINE:
        s = res["summary"][key]
        lines.append(f"| {label} | {s['n']} | {fmt_s(s.get('median_ms'))} | {fmt_s(s.get('p90_ms'))} | {fmt_s(s.get('min_ms'))} | {fmt_s(s.get('max_ms'))} |")
    lines += [
        "",
        "## Intervals (seconds; p90 is nearest rank)",
        "",
        "| Interval | What | n | median | p90 | min | max |",
        "|---|---|---|---|---|---|---|",
    ]
    for key, _, _, desc in INTERVALS:
        s = res["summary"][key]
        lines.append(f"| {key.replace('_', ' -> ')} | {desc} | {s['n']} | {fmt_s(s.get('median_ms'))} | {fmt_s(s.get('p90_ms'))} | {fmt_s(s.get('min_ms'))} | {fmt_s(s.get('max_ms'))} |")
    c = res["context"]
    ps = res["extra"]["prove_sign_ms"]
    bt = c["block_header_time_interval_s"]
    bs = c["block_seen_interval_ms"]
    lines += [
        "",
        f"Prove + sign (zenvoyd's prove_sign_ms): median {fmt_s(ps.get('median_ms'))} s, p90 {fmt_s(ps.get('p90_ms'))} s (n={ps['n']}).",
        f"Block context (stage window plus 60 s): {c['blocks_seen']} blocks seen; header-time spacing median {bt.get('median_s', '-')} s, p90 {bt.get('p90_s', '-')} s;"
        f" watcher-seen spacing median {fmt_s(bs.get('median_ms'))} s. Paid txs landed in {c['distinct_blocks_for_paid_txs']} distinct blocks"
        f" ({c['paid_txs_with_a_block']} with a block seen). Tip went back {c['tip_went_back_events']} times; watcher errors {c['watcher_errors']}.",
        "",
        "## Per run (seconds from t3, except t0 -> t3 and t0 -> t7)",
        "",
        "| run | height | t0->t3 | t3->t4 mempool | t3->t5 block | t3->t6 facilitator | t3->t7 | t0->t7 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in res["runs"]:
        i = r["intervals_ms"]
        h = r["watcher"]["block"]["height"] if r["watcher"]["block"] else "-"
        lines.append(f"| {r['run']} | {h} | {fmt_s(i['t0_t3'])} | {fmt_s(i['t3_t4'])} | {fmt_s(i['t3_t5'])} | {fmt_s(i['t3_t6'])} | {fmt_s(i['t3_t7'])} | {fmt_s(i['t0_t7'])} |")
    lines += ["", "## What this does not show", ""] + [f"- {x}" for x in m["does_not_show"]]
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    d, out_json, out_md = sys.argv[1:]
    res = build(d)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
        f.write("\n")
    with open(out_md, "w", encoding="utf-8") as f:
        f.write(markdown(res, out_json.rsplit("/", 1)[-1]))


if __name__ == "__main__":
    main()
