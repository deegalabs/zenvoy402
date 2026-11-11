#!/usr/bin/env python3
"""Tor vs clearnet latency benchmark for zenvoyd (issue #19, ADR-0013).

Drives a release `zenvoyd` binary against a throwaway, unfunded testnet wallet and records raw
samples plus medians as JSON in results/. No payment is made: paid x402 over Tor needs a public
merchant (see results/README.md, "what this does not show").

Usage (Linux, network access):
  python3 bench/tor_latency.py --bin target/release/zenvoyd --label <machine> [--samples 5]
"""
import argparse, json, os, platform, re, shutil, signal, socket, statistics, subprocess, sys, tempfile, time

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def run_once(bin_, d, passphrase, tor):
    args = [bin_, "--dir", d] + (["--tor"] if tor else []) + ["run", "--once"]
    t0 = time.monotonic()
    out = subprocess.run(args, input=passphrase + "\n", capture_output=True, text=True, timeout=600)
    wall = (time.monotonic() - t0) * 1000
    log = ANSI.sub("", out.stdout + out.stderr)
    if out.returncode != 0:
        sys.exit(f"run --once failed:\n{log[-2000:]}")
    boot = re.search(r"Tor bootstrapped ms=(\d+)", log)
    sync = re.search(r"synced .*sync_ms=(\d+)", log)
    return {
        "wall_ms": round(wall),
        "bootstrap_ms": int(boot.group(1)) if boot else None,
        "sync_ms": int(sync.group(1)) if sync else None,
    }


def fetch_series(bin_, d, passphrase, tor, urls, repeats):
    """Starts the daemon, then times `agent fetch` (process start included): the first fetch per
    host (new circuit under Tor) and `repeats` further fetches of the first host."""
    args = [bin_, "--dir", d] + (["--tor"] if tor else []) + ["run", "--interval", "3600"]
    # A socket left by a previous daemon would look "up" before this one is ready.
    try:
        os.unlink(os.path.join(d, "zenvoyd.sock"))
    except FileNotFoundError:
        pass
    daemon = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, text=True)
    daemon.stdin.write(passphrase + "\n")
    daemon.stdin.flush()
    sock = os.path.join(d, "zenvoyd.sock")
    deadline = time.monotonic() + 180
    while not accepting(sock):
        if time.monotonic() > deadline or daemon.poll() is not None:
            daemon.kill()
            sys.exit("daemon did not come up")
        time.sleep(0.5)

    def fetch(url):
        t0 = time.monotonic()
        out = subprocess.run([bin_, "--dir", d, "agent", "fetch", url],
                             capture_output=True, text=True, timeout=180)
        ms = round((time.monotonic() - t0) * 1000)
        ok = out.returncode == 0 and '"status": 200' in out.stdout
        return ms if ok else None

    try:
        first = [fetch(u) for u in urls]
        again = [fetch(urls[0]) for _ in range(repeats)]
    finally:
        daemon.send_signal(signal.SIGINT)  # zenvoyd shuts down cleanly on SIGINT
        try:
            daemon.wait(timeout=30)
        except subprocess.TimeoutExpired:
            daemon.kill()
    return first, again


def accepting(path):
    """True once a daemon is accepting connections on the socket (not just a leftover file)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            s.connect(path)
        return True
    except OSError:
        return False


def med(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs)) if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--samples", type=int, default=5)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    n = a.samples
    urls = ["https://www.example.com/", "https://www.iana.org/", "https://www.rfc-editor.org/",
            "https://www.wikipedia.org/", "https://www.debian.org/"][:max(1, n)]
    passphrase = "throwaway tor benchmark " + os.urandom(6).hex()
    d = tempfile.mkdtemp(prefix="zenvoy-torbench-")
    try:
        subprocess.run([a.bin, "--dir", d, "init"], input=f"{passphrase}\n{passphrase}\n",
                       capture_output=True, text=True, check=True)
        run_once(a.bin, d, passphrase, tor=False)  # account creation + first sync, not timed
        clear_runs = [run_once(a.bin, d, passphrase, tor=False) for _ in range(n)]
        cold = []
        for _ in range(n):
            shutil.rmtree(os.path.join(d, "tor"), ignore_errors=True)
            cold.append(run_once(a.bin, d, passphrase, tor=True))
        warm = [run_once(a.bin, d, passphrase, tor=True) for _ in range(n)]
        c_first, c_again = fetch_series(a.bin, d, passphrase, False, urls, n)
        t_first, t_again = fetch_series(a.bin, d, passphrase, True, urls, n)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    git = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")
    res = {
        "benchmark": "tor-latency",
        "label": a.label,
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git": git,
        "cpu": cpu,
        "threads": os.cpu_count(),
        "os": platform.platform(),
        "build": "release",
        "lightwalletd": "https://testnet.zec.rocks:443",
        "samples": n,
        "raw": {
            "clearnet_run_once": clear_runs,
            "tor_cold_run_once": cold,
            "tor_warm_run_once": warm,
            "clearnet_fetch_first_per_host_ms": c_first,
            "clearnet_fetch_repeat_ms": c_again,
            "tor_fetch_first_per_host_ms": t_first,
            "tor_fetch_repeat_ms": t_again,
            "fetch_urls": urls,
        },
        "median_ms": {
            "tor_bootstrap_cold": med([r["bootstrap_ms"] for r in cold]),
            "tor_bootstrap_warm": med([r["bootstrap_ms"] for r in warm]),
            "sync_round_clearnet": med([r["sync_ms"] for r in clear_runs]),
            "sync_round_tor": med([r["sync_ms"] for r in cold + warm]),
            "run_once_wall_clearnet": med([r["wall_ms"] for r in clear_runs]),
            "run_once_wall_tor_warm": med([r["wall_ms"] for r in warm]),
            "fetch_first_clearnet": med(c_first),
            "fetch_first_tor": med(t_first),
            "fetch_repeat_clearnet": med(c_again),
            "fetch_repeat_tor": med(t_again),
        },
    }
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"{int(time.time())}-tor-latency-{a.label}.json")
    with open(path, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res["median_ms"], indent=2))
    print(path)


if __name__ == "__main__":
    main()
