# Operator latency baseline, 2026-12-06

Raw evidence for [`docs/LOW_LATENCY_DECISION.md`](../../LOW_LATENCY_DECISION.md).
Every CSV row is one real `curl.exe` transfer (`GET /v1/info`, read-only)
from the owner's Windows 11 workstation over wired 1 GbE. Nothing is synthetic.

| File | Contents |
| --- | --- |
| `run1-cold-icmp-dns.csv` / `.summary.txt` / `.meta.json` | 18:12–18:24 UTC. ICMP (30 per operator), `nslookup` (10), cold requests (30, new process each). The `warm_*_first` rows are valid single samples. Run 1's other warm rows were lost to a harness bug (one `-o NUL` for many URLs) and are not used. |
| `run2-warm.csv` / `.summary.txt` / `.meta.json` | 18:25–18:33 UTC. Warm back-to-back (101 per operator) and idle-gap series (3 s × 21, 30 s × 5, 100 s × 3), one `-o NUL` per URL. |
| `protocol-and-dns.txt` | Windows `curl -V` (no HTTP/2 feature), negotiated HTTP version, and `nslookup -debug` TTL lines. |
| `git-curl-features.txt` | Git for Windows `curl -V`, which also lacks HTTP/2 and HTTP/3. Truncated after op2 when the probe was stopped. |
| `alpn.txt` | `scripts/latency/alpn_probe.py`: ALPN `h2` and TLS 1.3 offered by all three. Its connect and handshake timings were taken during a parallel `cargo` build and are **not** used as latency evidence. |
| `loopback-bench.jsonl` | Summary lines of `services/operator/tests/loopback_latency.rs`: three real operators on 127.0.0.1 driven by the real client, release and debug builds. Only the release numbers are used for SLOs. |

Reproduce:

```text
python -I scripts/latency/operator_baseline.py --out <dir>             # all phases
python -I scripts/latency/operator_baseline.py --out <dir> --mode warm # warm only
python -I scripts/latency/alpn_probe.py
```

Column definitions are in the script header. `tcp_ms` is computed as connect
minus name lookup. When curl overlaps connecting with a slow DNS answer, a
`_first` row can show an implausibly small `tcp_ms` next to a large `dns_ms`;
read DNS plus TCP together for those rows.
