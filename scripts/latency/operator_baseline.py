"""Latency baseline for CipherVault operators, measured with real curl requests.

Used for docs/LOW_LATENCY_DECISION.md. Every CSV row is one real curl
transfer; nothing is synthesised. Requests are read-only GETs of /v1/info.

Classes
  cold         new curl process per request: new TCP + TLS. DNS comes from the
               OS cache when warm; resolver misses show up as large dns_ms.
  warm_b2b     one curl process, N back-to-back requests on a reused connection
  warm_gapNs   one curl process, requests N seconds apart (curl --rate), to see
               whether the server keeps an idle connection across a poll gap.
               3 s is the TUI default poll interval.
  dns_nslookup nslookup wall time (asks the configured resolver directly)
  icmp         ping round-trip time
Rows whose class ends in _first opened the connection for a warm series.

Usage (Windows, from any directory):
  python -I scripts/latency/operator_baseline.py --out <dir> [--mode all|warm]
      [--hosts op1.cipherv.online,op2.cipherv.online,op3.cipherv.online]

Derived columns: tcp_ms = connect - namelookup, tls_ms = appconnect - connect,
ttfb_after_send_ms = starttransfer - pretransfer, body_ms = total -
starttransfer. Percentiles use linear interpolation between order statistics.
"""

import argparse
import csv
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

CURL = r"C:\Windows\System32\curl.exe" if os.name == "nt" else "curl"
NUL = "NUL" if os.name == "nt" else "/dev/null"
PATH = "/v1/info"

rows = []
rows_lock = threading.Lock()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def add(row):
    with rows_lock:
        rows.append(row)


def parse_json_lines(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") and '"time_total"' in line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def row_from(host, cls, seq, j):
    def f(k):
        try:
            return float(j.get(k, 0.0))
        except (TypeError, ValueError):
            return 0.0

    dns, conn, app = f("time_namelookup"), f("time_connect"), f("time_appconnect")
    pre, st, tot = f("time_pretransfer"), f("time_starttransfer"), f("time_total")
    return {
        "utc": now(),
        "host": host,
        "class": cls,
        "seq": seq,
        "http_code": j.get("http_code") or j.get("response_code"),
        "http_version": j.get("http_version"),
        "remote_ip": j.get("remote_ip"),
        "num_connects": j.get("num_connects"),
        "size_download": j.get("size_download"),
        "dns_ms": round(dns * 1000, 2),
        "tcp_ms": round(max(conn - dns, 0) * 1000, 2) if conn else 0.0,
        "tls_ms": round(max(app - conn, 0) * 1000, 2) if app else 0.0,
        "ttfb_after_send_ms": round(max(st - pre, 0) * 1000, 2),
        "body_ms": round(max(tot - st, 0) * 1000, 2),
        "total_ms": round(tot * 1000, 2),
    }


def curl(urls, extra=(), timeout=900):
    # One "-o NUL" per URL: curl pairs output options with URLs in order, and
    # an unpaired URL writes its body to stdout, corrupting the -w lines.
    args = [CURL, "-sS", "-w", "%{json}\\n", *extra]
    for url in urls:
        args += ["-o", NUL, url]
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return p.stdout, p.stderr


def cold(host, n):
    url = f"https://{host}{PATH}"
    for i in range(n):
        out, err = curl([url], timeout=60)
        js = parse_json_lines(out)
        if js:
            add(row_from(host, "cold", i, js[0]))
        else:
            add({"utc": now(), "host": host, "class": "cold", "seq": i, "error": err.strip()[:200]})
        time.sleep(1.0)


def warm(host, cls, count, gap=None):
    url = f"https://{host}{PATH}"
    extra = ()
    if gap:
        per_min = 60.0 / gap
        rate = f"{int(per_min)}/m" if per_min >= 1 else f"{int(round(3600 / gap))}/h"
        extra = ("--rate", rate)
    out, err = curl([url] * count, extra, timeout=(gap or 1) * count + 120)
    for i, j in enumerate(parse_json_lines(out)):
        add(row_from(host, cls if i else f"{cls}_first", i, j))
    if err.strip():
        add({"utc": now(), "host": host, "class": cls, "seq": -1, "error": err.strip()[:200]})


def dns(host, n=10):
    for i in range(n):
        t0 = time.perf_counter()
        p = subprocess.run(["nslookup", host], capture_output=True, text=True, timeout=30)
        ms = (time.perf_counter() - t0) * 1000
        ok = "Address" in p.stdout and "can't find" not in p.stdout
        add({"utc": now(), "host": host, "class": "dns_nslookup", "seq": i,
             "total_ms": round(ms, 2), "error": "" if ok else "lookup failed"})
        time.sleep(0.5)


def icmp(host, n=30):
    flag = "-n" if os.name == "nt" else "-c"
    p = subprocess.run(["ping", flag, str(n), host], capture_output=True, text=True, timeout=n * 5 + 30)
    for i, m in enumerate(re.finditer(r"time[=<]([\d.]+)\s?ms", p.stdout)):
        add({"utc": now(), "host": host, "class": "icmp", "seq": i, "total_ms": float(m.group(1))})


def headers(host):
    p = subprocess.run([CURL, "-sS", "-D", "-", "-o", NUL, f"https://{host}{PATH}"],
                       capture_output=True, text=True, timeout=60)
    keep = ("http/", "server:", "alt-svc:", "server-timing:", "via:", "connection:", "keep-alive:")
    return [line.strip() for line in p.stdout.splitlines() if line.lower().startswith(keep)]


def pct(values, p):
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 2)


def summarise():
    groups = {}
    for r in rows:
        if r.get("error"):
            continue
        groups.setdefault((r["host"], r["class"]), []).append(r)
    lines = [f"{'host':22} {'class':20} {'n':>4} {'metric':18} {'p50':>9} {'p95':>9} {'p99':>9} {'min':>9} {'max':>9}"]
    for (host, cls), rs in sorted(groups.items()):
        metrics = ["total_ms"]
        if cls.startswith(("cold", "warm")):
            metrics = ["dns_ms", "tcp_ms", "tls_ms", "ttfb_after_send_ms", "body_ms", "total_ms"]
        for m in metrics:
            vals = [float(r[m]) for r in rs if r.get(m) not in (None, "")]
            if vals:
                lines.append(f"{host:22} {cls:20} {len(vals):>4} {m:18} {pct(vals, 50):>9} "
                             f"{pct(vals, 95):>9} {pct(vals, 99):>9} {min(vals):>9} {max(vals):>9}")
        if cls.startswith("warm"):
            conns = sum(int(r.get("num_connects") or 0) for r in rs)
            lines.append(f"{host:22} {cls:20} {len(rs):>4} {'new_connections':18} {conns:>9}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--mode", choices=("all", "warm"), default="all")
    ap.add_argument("--hosts", default="op1.cipherv.online,op2.cipherv.online,op3.cipherv.online")
    ap.add_argument("--cold", type=int, default=30)
    ap.add_argument("--warm", type=int, default=101)
    args = ap.parse_args()
    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    gaps = [(3, 21), (30, 5), (100, 3)]
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    meta = {
        "started_utc": now(),
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "curl_version": subprocess.run([CURL, "-V"], capture_output=True, text=True).stdout.splitlines()[:4],
        "path": PATH,
        "mode": args.mode,
        "cold_n": args.cold,
        "warm_n": args.warm,
        "gaps": gaps,
        "headers": {h: headers(h) for h in hosts},
        "phases": [],
    }
    if args.mode == "all":
        ts = [threading.Thread(target=icmp, args=(h,)) for h in hosts]
        ts += [threading.Thread(target=dns, args=(h,)) for h in hosts]
        [t.start() for t in ts]
        [t.join() for t in ts]
        meta["phases"].append(("icmp+dns", now()))
        for h in hosts:
            cold(h, args.cold)
        meta["phases"].append(("cold", now()))
    for h in hosts:
        warm(h, "warm_b2b", args.warm)
    meta["phases"].append(("warm_b2b", now()))
    for gap, count in gaps:
        ts = [threading.Thread(target=warm, args=(h, f"warm_gap{gap}s", count, gap)) for h in hosts]
        [t.start() for t in ts]
        [t.join() for t in ts]
        meta["phases"].append((f"warm_gap{gap}s", now()))
    meta["finished_utc"] = now()
    keys = ["utc", "host", "class", "seq", "http_code", "http_version", "remote_ip", "num_connects",
            "size_download", "dns_ms", "tcp_ms", "tls_ms", "ttfb_after_send_ms", "body_ms", "total_ms", "error"]
    with open(os.path.join(args.out, f"baseline-{stamp}.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(args.out, f"baseline-{stamp}.meta.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
    with open(os.path.join(args.out, f"baseline-{stamp}.summary.txt"), "w") as fh:
        fh.write(summarise() + "\n")
    print("DONE", stamp)


if __name__ == "__main__":
    main()
