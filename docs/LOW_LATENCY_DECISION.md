# Low-latency operator path: decision record

- **Status:** Proposed, 2026-12-06. Nothing here is deployed.
- **Branch:** `feat/low-latency-placement`, based on `feat/tui-quiet-vault` @ `d409d59` (PR #151).
- **Verification:** local only. CI is billing-locked, so no part of this is production-ready.
- **Raw data:** [`docs/latency/2026-12-06/`](latency/2026-12-06/), produced by [`scripts/latency/operator_baseline.py`](../scripts/latency/operator_baseline.py).
- **WP4 (client connection hygiene):** implemented on `feat/wp4-connection-hygiene`, stacked on this branch. Results in §4.2, status in §9.
- **WP6 (push protocol v2):** implemented on `feat/wp6-protocol-v2`, stacked on WP5. Results in §4.3, status in §9.

## 0. Summary

1. **Reads and status are pure distance.** A warm `GET /v1/info` to any public
   operator costs one round trip: p50 239–240 ms, p95 256–269 ms (n = 100 per
   operator). The ICMP RTT is 232–241 ms at p50. Server and proxy time cannot
   be told apart from network jitter (under ~7 ms at p50). A cold request costs
   about three round trips plus DNS and TLS CPU: p50 788–813 ms, p95 946–964 ms.
2. **Writes are distance times round trips.** A push is a chain of sequential
   round trips to each operator. A real minimal push uploads at least 6
   objects and re-appends 3 bootstrap records, which comes to 14–15 round
   trips on warm connections and about 19 from a new CLI process. The push
   waits for *every* configured operator. With today's default of 3 of 3
   replicas, that means about 3.4–4.6 s per push from this workstation (model;
   see §2). No TUI or client-tuning change can get under about 14 × RTT.
3. **Decision.** Move the durable write quorum close to the client. Keep the
   public fleet for offsite durability.
   - A **regional pair** in two distinct failure domains becomes the durable
     write quorum (k = 2).
   - The **public fleet** becomes asynchronous offsite replication. Its lag is
     bounded and always reported.
   - A **local operator** is a read accelerator only. It never counts toward
     durability.
4. **What this branch implements.** One placement model (tier plus failure
   domain) that read preference, quorum accounting and the TUI all share. Under
   a declared topology, a same-host replica never counts and one failure domain
   counts once. Without a declared topology, behaviour is unchanged. It is not
   a latency win by itself. It is the safety prerequisite for quorum-first
   acknowledgement (WP5), which is the change that cuts write latency. The
   branch also fetches missing chunks for `pull`, `recover` and `run` eight
   at a time instead of one at a time (WP7).
5. **The prompt's example SLO "push ack p95 < 100 ms" is revised.** A real
   3-replica push between operators on this machine's loopback already
   takes 56 ms at p50 and 72 ms at p95 in a release build (§4.1). That cost
   is server-side work on the write path, before any network distance. Add
   14–19 round trips of regional RTT on top, and 100 ms is out of reach with
   today's protocol. It becomes plausible only after protocol v2 (WP6)
   reduces both the round-trip count and the per-request server work, with a
   regional RTT of about 10 ms or less. The interim target is p95 < 400 ms.
   The regional RTT from this workstation is **not measured yet** (WP2).

## 1. Measured baseline

### Method

| Item | Value |
| --- | --- |
| Machine | Windows 11 Pro 10.0.26320, 16 logical CPUs |
| Network | Wired 1 GbE (Realtek GbE NIC); DNS through the system-configured resolver |
| Client | `curl 8.23.0 (Windows) Schannel`, built without HTTP/2. Python 3.14.7 harness |
| Endpoint | `GET https://opN.cipherv.online/v1/info`: public, read-only, 442-byte JSON |
| Run 1 | 2026-12-06 18:12–18:24 UTC: ICMP, DNS, cold (warm rows from run 1 discarded, see below) |
| Run 2 | 2026-12-06 18:25–18:33 UTC: warm back-to-back and idle-gap series |
| Fleet build | `cv-operator-1..3` report `binary_version 1.0.38`, `build_sha fa94580` in `/v1/info` (read 2026-12-06). Zones us-central1-a, us-central1-b, us-east1-b per `scripts/gcp/deploy-operators.sh` |

Exact commands, as the harness runs them:

```text
# cold: one process per request, 1 s apart, 30 per operator
curl.exe -sS -w "%{json}\n" -o NUL https://op1.cipherv.online/v1/info
# warm back-to-back: one process, 101 URLs on one connection (first row = connection setup)
curl.exe -sS -w "%{json}\n" -o NUL <url> -o NUL <url> ... (x101)
# warm with idle gaps: same, spaced by --rate (3 s = TUI default poll; 30 s; 100 s)
curl.exe -sS -w "%{json}\n" --rate 20/m -o NUL <url> ... (x21)
# resolver: nslookup op1.cipherv.online (x10, timed by the harness)
# network RTT: ping -n 30 op1.cipherv.online
```

The first harness run passed one `-o NUL` for 101 URLs. curl then wrote every
later response body to stdout, which corrupted the timing lines, so only the
first row of each warm series survived. Those warm rows were discarded and the
warm phase re-run (run 2) with one `-o NUL` per URL. The cold, ICMP and DNS rows
from run 1 are unaffected: one URL per process.

### Results (milliseconds)

**Network RTT (ICMP, n = 30 each, 0 % loss)**

| Operator | p50 | p95 | p99 | max |
| --- | ---: | ---: | ---: | ---: |
| op1 | 240.5 | 253.8 | 258.8 | 260 |
| op2 | 236.0 | 252.0 | 252.7 | 253 |
| op3 | 232.0 | 252.0 | 268.3 | 275 |

**Cold request: new process, new TCP + TLS (n = 30 each)**

| Operator | DNS p50/p95 | TCP p50/p95 | TLS p50/p95 | TTFB after send p50/p95 | Body p50 | **Total p50 / p95 / p99** |
| --- | --- | --- | --- | --- | ---: | --- |
| op1 | 20.7 / 132.6 | 232.0 / 266.6 | 298.7 / 365.9 | 245.4 / 315.0 | 0.09 | **813.0 / 961.0 / 981.5** |
| op2 | 15.2 / 92.3 | 231.5 / 246.3 | 279.5 / 450.3 | 236.2 / 254.5 | 0.08 | **787.6 / 963.9 / 1060.9** |
| op3 | 17.0 / 97.9 | 228.9 / 247.1 | 298.8 / 481.5 | 232.0 / 253.9 | 0.07 | **798.2 / 946.5 / 1048.7** |

**Warm request: reused connection**

| Operator | Back-to-back (n = 100) p50 / p95 / p99 | 3 s gap (n = 20) p50 / p95 | 30 s gap (n = 4) p50 | 100 s gap (n = 2) p50 | New connections after the first |
| --- | --- | --- | ---: | ---: | ---: |
| op1 | 240.0 / 268.5 / 350.5 | 249.0 / 276.8 | 257.4 | 240.4 | 0 |
| op2 | 239.9 / 255.7 / 258.9 | 245.7 / 274.0 | 259.7 | 244.7 | 0 |
| op3 | 239.1 / 260.6 / 275.4 | 234.1 / 264.1 | 236.2 | 223.4 | 0 |

**Resolver (nslookup, n = 10 each):** p50 144 / 150 / 165 ms and p95 847 /
650 / 620 ms (op1 / op2 / op3). These are lookups the OS cache did not serve.
The remaining A-record TTLs the resolver reported were 226 s, 39 s and 7 s,
so cached answers expire within minutes.

**Protocol facts:** Responses carry `Via: 1.1 Caddy` and
`Alt-Svc: h3=":443"; ma=2592000`, and no `Server-Timing`. A TLS handshake
offering `h2, http/1.1` negotiates **h2** over **TLS 1.3** with a **Let's
Encrypt** certificate on all three (`alpn.txt`). Neither curl on this machine
can speak HTTP/2 (`protocol-and-dns.txt`, `git-curl-features.txt`), so the
HTTP numbers above are HTTP/1.1, which is also what the CLI speaks (see §2).

## 2. Where the time goes

**Cold request ≈ DNS + 3 RTT + TLS CPU.**

Take op1 at p50: 20.7 (DNS) + 232.0 (TCP, one RTT) + 298.7 (TLS 1.3, one RTT
plus about 60 ms) + 245.4 (request, one RTT) + 0.1 (body) ≈ 797 ms, against a
measured total of 813 ms.

- **DNS.** About 15–21 ms when the OS cache answers. When it misses, the
  resolver costs 144–165 ms at p50 and up to 850 ms at p95, and that happens
  every few minutes because of the short TTLs.
- **TCP.** One RTT.
- **TLS.** One RTT plus roughly 45–65 ms. Part of that is Schannel's
  certificate-chain work on the client. The CLI uses rustls, so its TLS cost
  is not measured.
- **Server.** Warm TTFB minus ICMP RTT is −0.5, +3.9 and +7.1 ms (op1, op2,
  op3). That is within jitter. Caddy plus the operator handler, which signs a
  fresh identity descriptor on every `/v1/info`, are not a measurable part of
  WAN latency. Deployed v1.0.38 does not emit `Server-Timing`. The middleware
  exists only on this branch's base (`services/operator/src/lib.rs`
  `trace_middleware`), so production handler time is inferred, not observed.
- **Body.** 0.1 ms.

**Warm request = 1 RTT.** No measurable server cost.

**Connection reuse across the TUI poll.** The TUI polls every 3 s through one
shared `reqwest::Client` (`apps/cli/src/lib.rs` `DEFAULT_TUI_POLL_MS = 3000`;
`apps/cli/src/tui/app.rs` `build_operator_http_client`, idle timeout 90 s).
The server kept idle connections open across 3 s, 30 s and 100 s gaps: zero new
connections in every warm series. After the first poll the TUI pays one RTT
per probe, which is the 243–246 ms the TUI shows. The TUI cannot show less
without a closer operator.

**HTTP version.** The workspace builds reqwest with
`default-features = false, features = ["json", "rustls-tls"]` (`Cargo.toml`).
`Cargo.lock` lists no `h2` dependency for reqwest, so the CLI, agent and TUI
speak **HTTP/1.1 only** even though Caddy offers h2 and h3. Each concurrent
request to one operator needs its own TCP+TLS connection. *(WP4 adds the
`http2` feature; see §9.)*

**Write path: sequential round trips per operator** (from
`crates/storage/src/pool.rs` `replicate_to_single_operator` and
`authenticate_all`):

| Step | Round trips |
| --- | --- |
| Challenge + session (`authenticate_all`, gated on *all* operators) | 2 |
| `GET /v1/info` (identity pin) | 1 |
| Per group of `c` objects (default `c` = 4): PoS dedup challenge, then PUT if absent | 2 × ⌈n/c⌉ |
| Lease commit | 1 |
| Readback PoS challenge per group (R04, mandatory) | ⌈n/c⌉ |
| Bootstrap record appends, one at a time (`B` = 3 today: genesis, device certificate, epoch envelope; `crates/local-store/src/db/mod.rs` `prepare_recovery_set_signed`) | B |
| Head append | 1 |
| Discovery readback | ≥ 1 |

- **Total, warm connections:** 6 + 3⌈n/c⌉ + B round trips (an upper bound:
  a group whose objects all pass the dedup challenge skips its PUT round
  trip). The pinned minimal case (n = 1, B = 1) is 10.
- **A real minimal push.** It uploads at least 6 objects
  (`crates/local-store/src/db/mod.rs` `recovery_objects`: snapshot record,
  manifest, one or more chunks, and the 3 bootstrap records), with B = 3.
  That is two upload groups: 15 round trips on the first push and 14 later,
  once the bootstrap records dedup.
- **New CLI process:** add 2 round trips for TCP+TLS. On HTTP/1.1, add 2 more
  when the first upload group opens parallel connections. Add DNS on a cache
  miss.
- **Wait for all.** `replicate_and_verify_inner` drains every operator's
  pipeline and only exits early when quorum is already impossible. Latency is
  therefore the *slowest* configured operator, whatever `--replicas` says.
- **After acknowledgement.** `cmd_push` then anchors the agent audit log
  (`apps/cli/src/commands/push.rs`), which adds more round trips to the
  command's wall time (3 since the fix noted under "Other paths" below).

A paused-clock test pins this model
(`crates/storage/tests/placement_latency.rs`):

- `single_object_push_costs_ten_sequential_round_trips_per_operator`
- `todays_push_waits_for_the_slowest_operator_even_with_near_replicas`: two
  5–8 ms replicas plus one 240 ms replica take exactly 10 × 240 ms.

**Implication.** At RTT ≈ 240 ms, a minimal push is about 14–15 × 240 ≈
3.4–3.6 s on warm connections. A new CLI process pays about 19 × 240 ≈ 4.6 s
plus DNS and local crypto. This is a model built from the code and the
measured RTT. No push was run against the public fleet, because that would
write to production.

With protocol v2 (WP6, §9) the warm count per operator is
4 + ⌈n/256⌉ + ⌈u/c⌉, where u is the number of objects not already held.
For the real minimal push above (n = 6, B = 3) that is a first push of
4 + 1 + ⌈6/4⌉ = 7 and later pushes of about 6 (u = 3 once the bootstrap
records dedup), against v1's 15 and 14. At 240 ms that is about
1.4–1.7 s instead of 3.4–3.6 s. A cold CLI process adds 2 round trips
for TCP+TLS, as in v1. The paused-clock tests
`push_v2_single_object_costs_six_round_trips_per_operator` (6 for one new
object, 5 on replay) and `push_v2_shortens_the_quorum_first_ack` pin the
v2 counts; loopback timings are in §4.3. No WAN push was run.

**Other paths found on the way:**

- **Agent (`apps/agent/src/watcher.rs`).** Builds a new `MultiOperatorPool`,
  with new reqwest clients, for every sync (lines 397, 473). Every background
  sync pays a cold handshake to every operator. *(Fixed by WP4.)*
- **Audit anchor after a push (`apps/cli/src/commands/agent_log.rs`).**
  Found during WP4 and **fixed after it**, on the same branch.
  - **Before.** After the push was durable, `anchor_agent_audit` built
    another pool, so new connections, and visited the operators one at a
    time: handshake, challenge, session and PUT, about 5 sequential round
    trips each. That is about 15 × RTT (about 3.6 s at 240 ms) of command
    wall time, outside the durable acknowledgement.
  - **Now.** `push` passes the pool it has just replicated with to
    `anchor_agent_audit_with_pool`. Every operator is authenticated and
    sent the checkpoint at the same time, over the connections
    replication left open. That is 3 round trips (challenge, session,
    PUT) for the slowest operator, about 0.7 s at 240 ms. It is still
    best-effort and after the acknowledgement. The checkpoint, its CID,
    the count of confirming operators and `audit_checkpoint.json` are
    unchanged.
  - **Trace ID.** The anchor requests now carry the push's trace ID
    (`X-CipherVault-Trace-Id`); the old fresh pool sent none. Operators use
    it only for request spans. Each operator already sees the anchor come
    from the same vault and device key moments after the push, so the ID
    links nothing new. The account identity is the one the old fresh pool
    set, because both pools come from `configured_operator_pool`.
  - **`agent-log anchor`** still builds its own pool, and now also
    contacts the operators concurrently.
  - **Tests.** `audit_anchor_contacts_every_operator_at_once` holds each
    operator's challenge and PUT at a shared barrier, so a sequential
    anchor would stall. `pull_sync_test` checks that a real push anchors on
    all 3 loopback operators.
  - **Not measured** over the WAN.
- **`pull`/`restore`/`recover`/`run`.** Serve chunks from the local store
  first. A missing chunk was fetched one CID at a time (`cmd_pull` in
  `restore.rs`, `recover.rs`, `run/mod.rs`), so N missing chunks cost N
  round trips. WP7 (this branch) fetches them eight at a time: ⌈N/8⌉. Each
  fetch still races every operator, so egress is three times the data.
- **The primary workstation's own reads do not touch operators.**
  `ciphervault run` decrypts from the local store when the chunks are present.
  The remote read path matters for status, for a second device, and for
  recovery.

## 3. Three latency classes, three budgets

| Class | What it is | What it may wait for |
| --- | --- | --- |
| Interactive read / status | `/v1/info`, TUI refresh, object reads for pull/restore | The nearest tier that holds a digest-verified copy |
| Durable write acknowledgement | `push` returns "durable" | k verified, read-back replicas in k distinct off-host failure domains |
| Background / offsite replication | The public fleet catching up | Nothing interactive. Lag is bounded, persisted and displayed |

## 4. Options evaluated

| Option | Evidence | Verdict |
| --- | --- | --- |
| **Local operator (same host)** | Loopback floor measured below (§4.1). It shares the client's disk, power and theft risk, and the client's local store already holds every chunk of its own snapshots. | **Read accelerator only.** It makes status instant and serves LAN peers. It must never count toward durability (enforced in this branch). On the primary workstation, most of its read benefit is cosmetic. |
| **LAN operator (another machine, same site)** | Not measured (no second machine). Expect 1–3 ms. | Useful for a second device's pull/restore. It is an independent host but the same site, so declare it with its own domain (`lan@home=`) and do not rely on it for site loss. |
| **Regional operator pair (nearest cloud/colo)** | Push ≈ (14 to 19) × r, where r is the regional RTT. r is **not measured** (WP2). | **Chosen** for the durable quorum. It needs **two** nodes in distinct failure domains. With one regional node plus offsite, a quorum of two still waits for the offsite RTT. |
| **GeoDNS** | Clients pin an identity key per endpoint (`MultiOperatorPool::new`, `CIPHERVAULT_OPERATOR_PINS`). One hostname answering as different operators would fail `Operator identity differs from its enrolled key`. | **Rejected** for operator names. Explicit client-side placement (`CIPHERVAULT_OPERATOR_REGIONS`) gives the same choice without breaking pinning. GeoDNS would be acceptable only for a stateless discovery name. |
| **Anycast** | Operators are stateful. Challenges, sessions, leases and recovery logs are per node. A BGP shift mid-push lands later requests on another node, and quorum accounting would count one "endpoint" whose bytes are on several machines. | **Rejected.** It breaks session state and makes durability counts meaningless. |
| **HTTP/2** | Caddy offers h2 (ALPN, measured). The CLI's reqwest lacks it. | **Adopted (WP4).** It saves the extra handshakes of parallel uploads (up to 2 RTT on the first upload group). It does not shorten the 14–15 round-trip critical path. |
| **HTTP/3 / QUIC** | Caddy advertises `h3`. reqwest's HTTP/3 needs the unstable `reqwest_unstable` cfg. | **Defer.** A 1-RTT combined handshake saves about 1 RTT on a cold connection. **0-RTT is rejected for every write** (challenge, session, PUT, lease, append): early data is replayable. |
| **TLS session resumption** | TLS 1.3 resumption is still 1 RTT without 0-RTT. Every CLI command is a new process, so the in-memory cache does not survive. | **Marginal.** It saves CPU, not round trips. |
| **DNS caching** | Misses cost 144–850 ms, and the short TTLs make misses frequent after a few idle minutes. | **Small infra fix (WP8):** raise A-record TTLs. This changes DNS, so it needs approval. Client-side IP pinning is rejected: it bypasses DNS-based rotation and complicates certificates. |
| **Preconnect / warm-up** | The agent re-handshakes every sync. A CLI push chunks and encrypts before its first request. | **Adopted (WP4).** Keep one pool in the agent. Open connections in parallel with local chunking. Saves 2 RTT (plus DNS) per sync or push when local work overlaps. |
| **Batching / fewer round trips** | 6 + 3⌈n/c⌉ + B per push (v1). | **Adopted (WP6, protocol v2, §9):** identity in the challenge, batched presence proofs, plain PUTs, lease overlapped with a batched fresh-nonce readback, ordered batch append. As built: 4 + ⌈n/256⌉ + ⌈u/c⌉ warm round trips per operator (u = objects not already held). |
| **Parallel uploads** | Already parallel across operators and within groups of 4. | Keep. On HTTP/1.1 more concurrency means more handshakes. Pair it with HTTP/2. |
| **Early quorum acknowledgement** | Today the push waits for the slowest operator (pinned by test). | **Adopt (WP5)**, but only with a declared topology, the placement rules of this branch, and a persisted outbox. Never as silent best-effort. |
| **Async offsite replication** | Operators already backfill ciphertext *objects* among themselves (`services/operator/src/swarm/repair.rs`: target 3, 30 s scan). Leases and recovery-log heads are client-authorized, so only the client can publish them. | **Adopt (WP5)** as a client-side outbox drained by the agent. The DHT repair path helps objects but cannot finish a replica on its own. |
| **Read caching** | The local store already caches everything this device wrote. | Covered by the local store and a local or LAN operator. No new cache needed. |
| **`--replicas 2` on today's fleet "for speed"** | The pool still waits for all three operators. All three are about 240 ms away. | **Rejected.** No latency gain, one fewer guaranteed replica. |

### 4.1 Local tier floor (loopback, measured)

`services/operator/tests/loopback_latency.rs` runs three real operators (the
production `create_router`, real signing, on-disk state) on 127.0.0.1 and
drives them with the real client over HTTP (no TLS):

```text
cargo test --locked -p ciphervault-operator --test loopback_latency -- --ignored --nocapture
```

Results from 2026-12-06 on the same workstation, in milliseconds. The push
case is one 4 KiB object plus a genesis record and head (10 sequential
requests per operator), with all 3 replicas required:

| Case | Build | n | p50 | p95 | p99 | max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `/v1/info`, reused connection | release | 200 | 0.37 | 0.53 | 0.71 | 0.88 |
| `/v1/info`, new TCP connection | release | 50 | 1.32 | 1.75 | 2.06 | 2.15 |
| Push, fresh pool (what a CLI process pays) | release | 30 | 56.5 | 72.1 | 75.3 | 76.1 |
| Push, reused pool (what a resident agent pays) | release | 30 | 58.0 | 87.3 | 100.7 | 102.6 |
| `/v1/info`, reused connection | debug | 200 | 3.13 | 3.69 | 4.31 | 4.59 |
| Push, fresh pool | debug | 30 | 257.9 | 372.9 | 1404.0 | 1824.5 |

What this shows:

- **Reads on a local tier meet any interactive budget.** Warm reads take
  under 1 ms; a new connection adds about 1 ms. The < 10 ms local SLO is met
  with room to spare.
- **Writes are not free even at zero distance.** Ten sequential requests to
  three operators take about 56 ms at p50 and 72 ms at p95. That is about
  5 ms per write request on the critical path, against 0.4 ms for a
  `/v1/info` round trip. The cost is server-side work in the write handlers
  (durable storage writes, receipt signing, recovery-log appends). WP6
  profiles those state operations directly; see §4.3.
- **Connection reuse barely matters on loopback.** Fresh and reused pools are
  within noise. On a WAN, each new connection costs 2 RTT, so it does matter
  there (WP4).
- **Debug builds overstate everything by roughly 4–8×.** Use only release
  numbers for SLOs.
- **Caveats.** The operators ran in the explicit legacy security mode (no
  enrollment lookups), so production strict-auth handlers will be somewhat
  slower. All three operators, and the client, shared one machine, one disk
  and one tokio runtime. The anonymous recovery-read limiter had to be
  disabled for the bench (§8). An e2-micro-class node has a much slower CPU
  and disk than this desktop, so its per-request write cost is likely larger
  and is **not measured**.

### 4.2 WP4 before and after (loopback, measured)

Same bench, same workstation, release builds, two runs each:

- **Before:** `da0044f` (this branch), 2026-12-06 19:44–19:46 UTC.
- **After:** `ce21d3c` (`feat/wp4-connection-hygiene`), 20:12–20:14 UTC. It
  adds `push_3_replicas_cached_connections`: a new pool per push over one
  `OperatorConnectionCache`, which is what the agent does after WP4.

Milliseconds, p50 / p95 / max. n is 200, 50 and 30 per push case, as in §4.1.

| Case | Before, run 1 | Before, run 2 | After, run 1 | After, run 2 |
| --- | --- | --- | --- | --- |
| `/v1/info`, reused connection | 0.35 / 0.47 / 0.91 | 0.33 / 0.41 / 0.64 | 0.52 / 1.81 / 3.75 | 0.30 / 0.52 / 0.77 |
| `/v1/info`, new TCP connection | 1.09 / 1.39 / 1.69 | 1.03 / 1.28 / 1.71 | 1.26 / 1.96 / 2.34 | 1.02 / 1.30 / 2.60 |
| Push, fresh pool | 47.0 / 60.0 / 66.4 | 49.6 / 65.5 / **10 118** | 58.6 / 101.5 / **7 747** | 48.5 / 57.4 / 75.6 |
| Push, reused pool | 49.5 / 78.2 / 87.3 | 44.7 / 59.9 / 160.8 | 48.6 / 487.3 / **10 069** | 48.8 / 59.2 / 132.6 |
| Push, cached connections (agent after WP4) | — | — | 53.3 / 63.4 / 66.5 | 55.2 / 73.0 / **10 071** |

What this shows:

- **No change on loopback, as expected.** Push medians stay between 45 and
  59 ms before and after. Two runs of the same build differ as much as
  before and after do.
- **Why loopback cannot show WP4.** A new loopback connection costs about
  0.7 ms more than a reused one (new minus reused `/v1/info`). On the WAN a
  new connection costs 2 RTT plus DNS, about 500 ms. Loopback is plain
  HTTP, and prior knowledge stays off, so HTTP/2 is never negotiated here.
- **The cached-connections case** builds new clients per push, and each
  transport also builds its own redirect-free control client. Its p50 is a
  few milliseconds above the reused pool in both runs. Not profiled.
- **Stalls of several seconds, before and after.** Four push cases had a
  single push (of 30) that took 7.7–10.1 s: before run 2 (fresh pool),
  after run 1 (fresh and reused pools) and after run 2 (cached
  connections). Three of the four took 10.07–10.12 s, which points to a
  10 s timeout somewhere on the loopback write path. One is on the
  unchanged baseline, so WP4 did not introduce them. They set p99 and the
  maximum. The reused pool in after run 1 also had two pushes near 0.5 s,
  which set its p95. The §4.1 runs earlier the same day had none. Another
  agent session was active on this machine during these runs; its load
  was not controlled. **Not investigated.**

The evidence that the mechanisms work comes from tests that count real TCP
connections on a loopback stub (`crates/storage/src/pool.rs`), not from
these timings:

- `connection_cache_reuses_connections_across_pools_but_not_client_state`: a
  pool per sync opens a new connection every time; the cache reuses one
  across pools while trace ID and account identity start empty; a pin or
  operator-list change replaces the connections.
- `preconnect_sends_one_anonymous_info_request_and_warms_the_pool`: the
  warm-up is one `GET /v1/info` with no `X-CipherVault-*` or
  `Authorization` header, even with a trace ID and account identity set,
  and the pool's next request reuses its connection.

Expected WAN effect (model, **not measured**):

- **Agent:** saves DNS plus 2 RTT (about 0.5 s at 240 ms) on every sync
  that starts within 90 s of the previous one. Operators are contacted in
  parallel, so that is per sync, not per operator. Syncs further apart
  reconnect as before.
- **Push:** saves min(L, DNS + 2 RTT) before the first write, where L is
  the local work between the warm-up and replication: authority checks,
  capture, encryption, the local commit and head signing. A hardware-token
  touch makes L several seconds; L is **not measured** otherwise. This
  assumes HTTP/2, where the warmed connection is usable as soon as its
  handshake completes. On HTTP/1.1 it becomes usable only after the
  `/v1/info` answer, one RTT later.
- **HTTP/2:** the concurrent requests of an upload group share one
  connection, which saves up to 2 RTT on the first group of a cold push.
- **How to measure it:** `replication_ms` in `PUSH_OK` and
  `WATCH_SYNC_OK`. For the agent, compare syncs with
  `connection_pool_reused` true and false.

### 4.3 WP6 before and after (loopback, measured)

Same bench, same workstation, release builds, three runs on 2026-12-07.
The code was **uncommitted** in the `CipherVault-wp6` worktree on
`feat/wp6-protocol-v2` (HEAD `b2dbf4b`, the WP5 base, plus the WP6 diff)
when these ran; this document is committed with that diff. The bench
gained `push_3_replicas_fresh_pool_v1` (`CIPHERVAULT_PUSH_PROTOCOL=v1`),
so v1 and v2 are compared inside one run. One 4 KiB object plus genesis
and head, 3 replicas required, as in §4.1. That is 9 sequential requests
per operator on the bench's v1 path (the identity already arrived with
the challenge, §9) and 6 on v2, against 10 for the pre-WP6 code in §4.1.

Milliseconds, p50 / p95 / max. n is 200, 50 and 30 per push case.

| Case | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| `/v1/info`, reused connection | 0.24 / 0.36 / 0.71 | 0.34 / 0.46 / 1.54 | 0.31 / 0.37 / 0.45 |
| `/v1/info`, new TCP connection | 0.68 / 0.87 / 0.96 | 0.92 / 1.45 / 2.25 | 0.86 / 1.03 / 1.10 |
| Push v1, fresh pool | 65.4 / 792.5 / **10 072** | 46.3 / 163.0 / 564.6 | 44.8 / 68.1 / 1 140.1 |
| Push v2, fresh pool | 59.7 / 86.9 / 99.3 | 75.4 / 124.4 / 436.4 | 45.5 / 53.2 / 61.8 |
| Push v2, reused pool | 60.6 / 80.9 / 85.5 | 76.6 / 141.0 / 170.3 | 46.5 / 66.1 / 71.5 |
| Push v2, cached connections | 52.8 / 79.8 / 123.0 | 75.6 / 226.0 / 372.5 | 57.5 / 112.7 / 453.5 |

Write-path profile (`operator_write_path_costs`, same runs): each state
operation a push triggers, timed directly with no HTTP. n = 50 each.
Milliseconds, p50 / p95. Run 2 is omitted here because its p95s are
inflated across the board (75–102 ms; see below).

| State operation | Run 1 | Run 3 |
| --- | --- | --- |
| `put_object_with_voucher`, 4 KiB (`state_put_object_4k`) | 2.53 / 3.97 | 2.70 / 4.48 |
| `generate_pos_proof` (`state_pos_proof`) | 8.00 / 10.77 | 9.47 / 13.42 |
| `create_lease_with_voucher` (`state_create_lease`) | 2.56 / 4.86 | 2.58 / 6.73 |
| `append_recovery_record`, new (`state_append_record_new`) | 1.92 / 4.04 | 2.04 / 4.65 |
| `append_recovery_record`, duplicate (`state_append_record_duplicate`) | 8.54 / 14.08 | 9.73 / 12.41 |
| `get_recovery_records` (`state_read_recovery_log`) | 0.16 / 0.32 | 0.17 / 0.25 |

What this shows:

- **No separable v1-versus-v2 win on loopback, as expected.** Fresh-pool
  medians overlap (v1 44.8–65.4 ms, v2 45.5–75.4 ms across runs), and two
  runs of the same code differ by as much as v1 and v2 do. Against the
  earlier v1 baselines (p50 56.5 / p95 72.1 ms in §4.1; medians 45–59 ms
  in §4.2) v2 is in the same range. At zero distance the cost is the
  server state work below, which v2 deliberately preserves: the same
  PUTs, proofs of storage, lease and record appends. The requests v2
  removes (identity fetch, separate per-record round trips, the
  discovery read) are the cheap ones on loopback. v2's win is the WAN
  round-trip count, 9–10 down to 6 for this case and 14–15 down to 6–7
  for a real minimal push, pinned by the paused-clock tests (§2, §9) and
  **not measured** over any network.
- **Two state operations dominate the write path.** Proof of storage
  (read the stored bytes back, hash, sign) and a **duplicate** recovery
  append (scan, parse and verify the existing log to authorize) each
  cost about 8–10 ms at p50, three to four times a PUT, a lease or a
  new-record append (about 2–3 ms). Reading the log back is negligible.
  A rough sum of the p50s for one minimal push to one operator (PUT +
  readback proof + lease + one new and one duplicate append, because
  the bench sends the genesis record as both bootstrap and head) is
  about 25 ms of serialized state work, which is consistent with
  45–60 ms wall time for three operators sharing one disk and CPU. That
  sum is arithmetic on the profile, not an end-to-end attribution.
  Cutting this floor means cheaper proofs and duplicate appends, not
  fewer round trips. *(Correction, §4.4: this profile understated the
  scan's growth — its new append went to an empty log and its duplicate
  to a 1-record log — and both costs turned out to be a Windows
  first-open-after-write penalty, not the parsing or verification
  guessed here.)*
- **The known stalls are still here.** Run 1's v1 case has one 10.07 s
  push, matching the 10 s signature in §4.2, and run 3's v1 case has a
  1.14 s maximum. Run 2 is inflated everywhere, the profile included,
  which is other load on this machine. The v1 case also runs first in
  every bench invocation, so load drift between cases can bias a single
  run in either direction (run 2).
- **Caveats, as in §4.1.** Legacy security mode (no enrollment lookups),
  one machine, one disk and one runtime for all three operators and the
  client, release build, and other load on the workstation not
  controlled. Nothing here measures strict-auth mode or an
  e2-micro-class node (§11).

### 4.4 WP9 write path and stall (measured)

WP9 set out to attribute the two costs §4.3 flagged (proof of storage and
duplicate recovery appends at 8–10 ms) and the ~10 s loopback stall.
Measured 2026-12-07 on `feat/wp9-write-path` (base `f87d3a2`, WP9 diff
uncommitted at measurement time; this section is committed with it).
The profile splits both operations by phase through the operators' own
timed variants, at log lengths 1/16/64/256, 3 runs each, release builds,
on this Windows desktop **and** on Linux (Docker `rust:bookworm` on
Docker Desktop's WSL2 VM, source and data on Linux filesystems; rustc
1.98.1 on Windows, 1.100.1 in the container). Ranges below are p50
across the 3 runs unless stated.

**Attribution: proof of storage is the file read — on Windows only.**

| `generate_pos_proof` phase (4 KiB) | Windows p50 | Linux p50 |
| --- | ---: | ---: |
| Read stored bytes (`fs::read`) | 6.8–8.9 ms | 0.035–0.067 ms |
| Hash with nonce | 0.005 ms | 0.004–0.005 ms |
| Sign, legacy Ed25519 | 0.030–0.041 ms | 0.030–0.033 ms |
| Sign, hybrid (`cvpq1:`) | 0.84–1.36 ms | 0.67–1.14 ms |
| Whole proof (legacy) | 7.1–7.5 ms | 0.096–0.110 ms |

**Attribution: the append scan is cheap; the first open after a write is not.**

Decoding and verifying one record costs about 2–3 µs on both platforms:
duplicate-append scans of a log that was not just written measure
0.05/0.09–0.14/0.23–0.31/0.62–0.68 ms at 1/16/64/256 records on Windows
and 0.01/0.04–0.05/0.12–0.16/0.5–0.6 ms on Linux. The 8–10 ms duplicate
append in §4.3 was something else: on this Windows machine the **first
open of a file after it was written costs about 7 ms**, whoever performs
it. Scan a just-written log and the penalty lands in the scan; with a
cache (below) it moves to the write open (0.8 → 7.7–9.1 ms) or to the
next read (`get_recovery_records` 0.13 → 6.6–7.2 ms when it became the
first open). Objects behave the same. That is the signature of
antivirus scanning on open of recently modified files; which filter
driver is responsible was not traced, and no system or AV setting was
changed (hard constraint). On Linux there is no such penalty: whole
proof 0.1 ms, duplicate append 0.07–0.08 ms, and new appends are
dominated by the `sync_all` write (1.4–2.7 ms on this VM's disk).

So §4.3's floor is a **Windows workstation artefact**, not operator
cost on the fleet's platform. What *is* real on Linux:

- **Durable writes.** `sync_all` inside the append, object PUT
  (4.2–4.6 ms) and lease persist (4.0–4.8 ms) on the WSL2 disk. These
  buy durability and are not safely removable.
- **Hybrid signing.** About 0.7–1.1 ms per proof (p95 2.2–2.7 ms),
  both platforms. A v2 presence batch signs one receipt per held
  object, serially, so a hybrid operator pays roughly n ms there.
  One signature over a batch of proofs would cut it, but that is a
  protocol change needing design review (not built here).
- **Scan growth.** Every append rescanned the whole log (0.6 ms at 256
  records, extrapolating to about 25 ms at the 10 000-record cap on
  this hardware, more on an e2-micro), once per recovery record —
  B + 1 times per push. Fixed below.

**The 10 s stall is the same Windows file-read penalty, to an extreme.**
A 300-push stress run (`push_stall_hunt`, fresh pool each, per-push
trace IDs) caught pushes of 10 062 ms and 5 279 ms; their operator
spans attribute 10 032 ms and 5 227 ms to **one readback
`pos_challenge` request** each, everything else in single-digit ms.
At the state layer, with no HTTP at all, one `generate_pos_proof`
read took 10.03 s in step 1, and read outliers of 0.4–1.1 s recur
across profile runs. Ruled out: client timeouts and connect time
(the server span accounts for the whole stall), `bounded_io`
starvation (it is a `try_acquire` 503, not a queue, and the stall
reproduces without HTTP), `sync_all` (write spans in the same pushes
are 2–7 ms), `WITNESS_TIMEOUT` (also 10 s, but witnessing never runs
in the bench) and the 503 retry loops (no 503 in the traces). On
Linux, no read in 600 profiled proofs exceeded 0.4 ms. **No fix is
possible server-side without weakening R04** — the read-back must
happen — and none is needed on the operators' platform. On Windows
loopback the stall will keep recurring occasionally; `push_stall_hunt`
stays as the regression signal, and after-fix bench runs still
show maxima of 2.26–2.98 s from the same tail.

**Fix built: derived per-locator authorization cache (§9 WP9).**

Appends now reuse the authorization state a full scan derived, while
the log length still equals the cached committed offset; compaction,
expiry, restores and any length mismatch fall back to a full scan.
Phase timings at 256 records, p50 ranges over 3 runs:

| New append, 256-record log | Before | After |
| --- | ---: | ---: |
| Scan/lookup, Windows | 8.0–8.7 ms | 0.04–0.06 ms |
| Scan/lookup, Linux | 0.76–0.78 ms | 0.005–0.009 ms |
| Total, Linux | 2.67–2.85 ms | 1.51–2.04 ms |
| Duplicate total, Linux | 0.52–0.63 ms | 0.010–0.011 ms |
| Duplicate total, Windows (256 records) | 0.69–0.77 ms | 0.09–0.12 ms |

Two hedges. On Windows the new-append **total** is unchanged
(8.1–9.4 ms): the write open becomes the first open and inherits the
~7 ms penalty the scan used to pay. The cache removes opens (a
duplicate append no longer opens the file at all: 7.4–8.0 → 0.16–0.19 ms
in the §4.3-shaped case, which is where the B bootstrap re-appends on
later pushes land) but cannot remove the platform penalty from the
opens that remain. After-fix loopback push medians (33.5–38.2 ms v2
fresh pool, 33.8–34.7 ms v1) sit below §4.3's, but run-to-run load
variance on this machine is as large, so that direction is suggestive,
not proven. On Linux the remaining append cost is the durable write
itself (1.4–1.9 ms), which is the floor the §5 SLO row refers to.

Caveats as §4.3, plus: "Linux" here is a Docker container on this
desktop's WSL2 VM — same CPU and physical disk as the Windows runs,
kernel and filesystem Linux, but **not** an e2-micro. Hybrid signing
was profiled; strict-auth mode still was not.

### 4.5 Emulated WAN (WP10)

An acceptance harness (`apps/cli/tests/emulated_wan.rs` plus
`apps/cli/tests/common/wan_proxy.rs`) runs the real `ciphervault`
binary and real in-process operators over HTTP behind one delay proxy
per operator on loopback, under a declared topology
(`regional@metro-a`, `regional@metro-b`, `offsite@us-central1` ×2,
`offsite@us-east1`, optional `local=`) with real identity pins.
The proxy delays each direction by a configurable one-way delay
(strict FIFO, arrival-timestamped), delays upstream connects by one
RTT (TCP handshake stand-in), and switches between open, blackhole
and refuse at runtime. Correctness tests run at r = 4 ms/offsite
40 ms RTT and are not ignored; the matrix below is ignored and
release-only. Everything here is **emulated**: plain HTTP (no TLS),
no DNS, no loss or congestion, legacy security mode, desktop
hardware, and five operators sharing one process — including the
production per-process `bounded_io` cap of 16, which a real fleet
gets per operator machine. Measured 2026-12-07 on
`feat/wp10-emulated-wan`, two runs; ranges span both.

**Correctness (WP5 end to end).** All scenarios pass: quorum ack at
k = 2 with offsite queued and not yet holding the head; kill right
after the durable line (outbox rows survive, pull from the regional
pair alone succeeds with offsite refusing, then convergence);
one/both regionals down (ack moves offsite); placement-impossible
with `local=` up (ack refused, never printed durable); drain through
an offsite partition (failed row visible with attempts/last_error,
then heals); operator restart on the same data dir mid-drain
(converges, head stored once); `--ack all` waits for everyone and
clears superseded rows. The mixed-protocol case (g) was not built —
the proxy is byte-level, not HTTP-aware; the existing pool- and
transport-level fallback tests cover v1 fallback.

**Matrix: the real HTTP stack obeys the round-trip model where this
machine lets it.** Resident-pool cells (n = 1, B = 1) fit the model
closely: ack-all is flat across the whole r sweep as predicted
(v2 p50 1473–1495 ms vs model 1489; v1 2197–2225 vs 2209; residuals
within ±20 ms in almost every cell), and quorum cells at RTT 2–5 ms
fit within ~15 ms (v2 p50 52–77 ms). CLI-process cells fit the same
counts plus a process floor (v2 quorum floor 143–169 ms, v1
180–215 ms): ack-all is flat (v1 4753–4901, v2 2841–2900 ms) and
clean quorum medians follow RT × RTT (v1 at RTT 50: 999–1000 ms vs
model 965–1039). Two contaminations, both reported rather than
smoothed over: (i) this workstation's filesystem stalls (§4.4) put a
1.7–4.2 s quantum into the tail of many quorum cells (p95s up to
11 s in early old-proxy runs), occasionally shifting a median; and
(ii) quorum bursts run five pipelines at once against the shared
in-process I/O cap, which a real fleet does not share. An early
proxy version also stacked its delay per TCP segment; those runs
were discarded and the pump was fixed (reader/writer split) before
the runs reported here.

**Durability window.** With the production drain loop running at
its 30 s cadence, ack-to-all-offsite-durable over 10 pushes measured
p50 31.2 s, p95 31.4 s, max 31.4 s. The tightness is phase-locking:
each push went out just after the previous convergence tick, so
almost every sample waited nearly a full cadence (the agent's own
`lag_secs` agrees: 30–32 s). The bound, not the sample phase, is the
claim: at most one cadence (30 s) plus one offsite drain replication
(seconds at offsite RTT) while an agent runs — comfortably inside
the §5 lag SLO. Without an agent, rows wait visibly (TUI `Offsite`
line, outbox summary) until the next agent or `push --ack all`; the
snapshot stays durable in the k acked domains throughout.

**r_max (from the model fitted to the clean cells).** Quorum-ack p95
≈ floor + RT × RTT + ~15 ms clean tail, with RT = 6 (v2 resident,
floor 40–46 ms), RT = 7 (v2 CLI incl. one connection RTT, floor
143–169 ms), RT = 9/15 for v1 resident/CLI:

| Path | 100 ms SLO | 400 ms SLO |
| --- | --- | --- |
| v2, resident pool (warm) | RTT ≤ ~7 ms | RTT ≤ ~57 ms |
| v2, CLI process (warm HTTP) | unreachable: floor alone > 100 ms | RTT ≤ ~32 ms |
| v2, CLI cold (+TLS 1 RTT + ~60 ms CPU, DNS ~20 ms cached, from §1) | unreachable | RTT ≤ ~18 ms |
| v1, resident (for the interim row) | RTT ≤ ~5 ms | RTT ≤ ~37 ms |

So WP2's "r p95 ≤ 25 ms" acceptance is consistent with the interim
400 ms SLO but **not** with the 100 ms v2 SLO, which needs r p95 of
about 7 ms and a resident (agent) push path; a cold CLI process
cannot meet 100 ms at any r on this hardware. §5 and §9 WP2 are
updated accordingly; choosing between those thresholds is the
owner's provider/budget decision. A later Linux run of the same
matrix (Docker-on-WSL2, with the owner's approval for the container
package downloads) agrees where it is clean — resident ack-all flat
(1473–1552 ms), resident v2 quorum at RTT 2–5 ms p50 73–85 ms — and
shows the same quorum-tail contamination, confirming it as process
topology, not platform; its CLI floors are container-bound and not
representative. It also caught a real harness portability bug: the
in-process drain silently relied on a host-provisioned keystore,
absent in a clean container (fixed on top of WP10).

## 5. Decision: topology and SLOs

```text
                         workstation (client)
            local store = replica 0 · keys and plaintext never leave
                                 │
     ┌───────────────────────────┼──────────────────────────────────────┐
     │ loopback (measured §4.1)  │ LAN (not measured, ~1–3 ms)          │
     ▼                           ▼                                      │
 local operator            LAN operator (optional)                      │
 tier=local                tier=lan, domain=home                        │
 read cache only,          independent host, same site                  │
 NEVER counts                                                            │
                                 │ regional RTT r (NOT measured; need r ≤ 25 ms)
                 ┌───────────────┴───────────────┐
                 ▼                               ▼
          regional A                       regional B
          tier=regional, domain=metro-a    tier=regional, domain=metro-b
          └──────── durable write quorum k = 2 (distinct domains) ────────┘
                                 │ async outbox, lag bounded and shown
                                 │ WAN RTT 232–241 ms (measured)
             ┌───────────────────┼───────────────────┐
             ▼                   ▼                   ▼
            op1                 op2                 op3
     us-central1-a        us-central1-b          us-east1-b
     domain=us-central1   domain=us-central1     domain=us-east1   (offsite)
```

Declared as (this branch parses it):

```text
CIPHERVAULT_OPERATOR_REGIONS="local=http://127.0.0.1:8201;regional@metro-a=https://ra.example;regional@metro-b=https://rb.example;us-central1=https://op1.cipherv.online,https://op2.cipherv.online;us-east1=https://op3.cipherv.online"
```

### SLOs (proposed)

| Path | Target | Why this number |
| --- | --- | --- |
| Local status / read, warm | p95 < 10 ms | Measured 0.53 ms warm and 1.75 ms on a new connection (release loopback, §4.1). |
| Regional read, warm | p95 < 50 ms | One RTT plus about 1 ms. Requires choosing a site with r p95 ≤ 40 ms (WP2). |
| Durable push ack, today's protocol, k = 2 regional | p95 < 400 ms | About 19 × r (cold CLI) plus the measured write-path floor (72 ms p95 on this desktop; slower on small VMs). Achievable if r p95 ≤ ~15 ms. Interim target. |
| Durable push ack after protocol v2 (WP6) | p95 < 100 ms | Emulated (§4.5): reachable only on the resident/agent path (floor 40–46 ms + 6×RTT), which needs r p95 ≤ ~7 ms. A cold CLI process cannot meet it at any r on this hardware: its measured floor alone is 143–169 ms before TLS/DNS. Treat 100 ms as the resident-push SLO; CLI pushes follow the interim target. Also needs low single-digit fsync latency on real operator disks (§4.4). |
| Offsite replication lag (online client) | p95 < 5 min; warn at 15 min; alarm at 1 h; never silent | The outbox drains on the agent's next tick. A WAN push is about 3–4 s, so minutes leave room for retries. |
| Cold WAN status (unchanged path) | Reported as is, cold and warm labelled separately | Distance; not a target. |

The prompt's example "push ack p95 < 100 ms with a local/regional quorum" is
revised. A local replica cannot be part of the durable quorum. With today's
protocol, even a zero-distance 3-replica push measured 72 ms at p95 (§4.1),
so 100 ms leaves no room for any regional round trips.

## 6. Quorum and failure domains

**Today.**

- `--replicas` defaults to `DEFAULT_REQUIRED_REPLICAS = 3`, which equals the
  three configured operators. Any one operator down fails the push, and the
  snapshot stays queued: zero write fault tolerance.
- The three "independent replicas" printed by `push` are 2 GCP regions, 1
  provider, 1 project, 1 administrator, all on e2-micro. They are independent
  at zone level, not at provider or account level.

**With the decided topology.**

- **Ack rule.** Acknowledge only when k = 2 receipts are verified *and read
  back* from k distinct off-host failure domains.
  - Same-host operators never count (implemented in this branch:
    `OperatorTopology::independent_replicas`, `StorageError::PlacementDeficit`).
  - Two operators in one declared domain count once (implemented).
- **Durability window.** From the ack until the first offsite region holds the
  closure and head, the snapshot exists in three places: the client's local
  store, regional A and regional B. Losing it requires losing both regional
  domains *and* the client within that window. The window is bounded by the
  outbox SLO (p95 < 5 min while online). It grows while the client is offline,
  and the TUI must show that growth.
- **Crash and recovery semantics (WP5).**
  - The outbox entry (endpoint × snapshot) is written to the local store
    *before* `push` reports durable.
  - A client crash after the ack resumes from the outbox on the next agent
    tick or push.
  - A regional node lost after the ack: the other one still holds the closure,
    and the outbox or repair restores the count.
  - If both regional nodes are down, the ack falls back to waiting for offsite
    receipts: slower but still durable. It never acknowledges on fewer
    domains.

| Failure | Reads | Durable ack | Offsite |
| --- | --- | --- | --- |
| Local operator down | Fall back to regional/offsite after ≤ 250 ms preferred-tier timeout | Unaffected | Unaffected |
| One regional down | Other regional serves | Waits for the next domain (offsite) | Unaffected |
| Both regional down | Offsite serves (WAN latency) | Waits for 2 offsite domains (today's latency) | — |
| One offsite region down | Unaffected | Unaffected | Lag grows for that domain; shown |
| Client disk lost after ack, before offsite | Restore from regional pair | — | Outbox lost with the disk; regional pair plus DHT object repair hold the data; heads already on the pair |
| Metro-wide event | Offsite serves | Pick regional domains in different providers or metros to avoid correlated loss | Unaffected |

## 7. Rejected alternatives (summary)

- **Quorum of one, or acknowledging on the local replica:** no independent
  copy exists at ack time.
- **Silent "best effort" for the remaining operators:** violates "durability
  must be explicit". WP5 uses a persisted outbox with a stated window instead.
- **GeoDNS or anycast for operator hostnames:** breaks identity pinning and
  stateful sessions; corrupts quorum accounting.
- **HTTP/3 0-RTT for writes:** replayable.
- **Persisting session tokens on disk to skip authentication:** credential at
  rest on the client. The agent may keep sessions in memory.
- **Client-side DNS bypass or IP pinning:** operational fragility for at most
  one resolver lookup.
- **Hiding cold-start costs in the TUI** (for example, showing only warm
  medians without labelling): the TUI keeps labelling scope, and the server
  versus network split.
- **Promoting a "fast" public operator to REGIONAL in the TUI by latency
  alone:** the pool would not prefer it. This branch removes the 120 ms
  heuristic so the label matches the client's actual read preference.

## 8. Security, operational and cost trade-offs

- **Zero knowledge:** unchanged. New operators store ciphertext only. Placement
  changes *where* ciphertext lives, not what it is.
- **Identity and enrollment:**
  - Each new node is a new trust anchor. It needs a pinned key
    (`CIPHERVAULT_OPERATOR_PINS` / operators.json) and device enrollment
    (`CIPHERVAULT_OPERATOR_REQUIRE_ENROLLMENT=true` on the fleet).
  - The local operator has its own signing key on disk, and it only holds
    ciphertext already in the local store.
  - TLS verification and pinning stay mandatory; nothing in this design
    relaxes them.
- **Attack surface:** each regional node adds a public TLS endpoint, a service
  token, and mesh and witness configuration. Use the same R5c rollout runbook
  and hardening as op1–op3.
- **Operations:**
  - Two more nodes to patch, back up and monitor.
  - Mesh membership (`scripts/gcp/mesh-node.sh`) and witness settings
    (`scripts/gcp/set-operator-flags.py`) need updating per membership change.
  - The fleet validator quorum is still unconfigured (unrelated, unchanged).
- **Cost:** two more small VMs of the founding-fleet class plus egress for
  offsite replication. No prices are quoted here because they depend on the
  provider chosen in WP2.
- **Rate limits:**
  - The operator's default HTTP limit is 600 requests/min per client key
    (`services/operator/src/lib.rs` `DEFAULT_HTTP_RATE_LIMIT_PER_MIN`).
  - A push issues up to 3n + 6 + B requests per operator. Non-GET 429s
    (challenge, lease, append) are not retried, so pushes of a few hundred
    objects within a minute can drop an operator from the quorum.
  - A second, stricter tier limits anonymous recovery-log reads to 60/min per
    client key (`DEFAULT_RECOVERY_READ_LIMIT_PER_MIN`). Every push's
    discovery readback is such a read, so one client can complete at most
    about 60 pushes per minute per operator. The loopback bench hit this and
    has to disable the tier.
  - Protocol v2 batching reduces both.
- **Observations for the owner (not verified, not probed):**
  - The deployed Caddy configuration differs from `deploy/gcp/Caddyfile.gcp`.
    The repository copy uses `tls internal`, while the fleet serves Let's
    Encrypt certificates.
  - `/metrics` is loopback-only by peer address
    (`handlers.rs` `get_metrics`), but Caddy on the same host proxies from
    127.0.0.1. Unless the deployed Caddyfile blocks the path, `/metrics` may be
    public. Check with
    `curl -s -o NUL -w "%{http_code}" https://op1.cipherv.online/metrics`
    (expect 403 or 404).

## 9. Work packages

Each package lists files, kind, latency effect and how it is measured, tests,
security impact, and what must be deployed before the next one.

**WP0: Measurement and decision record.** Docs and tooling. **Done in this branch.**
- **Files:** `scripts/latency/operator_baseline.py`, `scripts/latency/alpn_probe.py`, `docs/latency/2026-12-06/*`, `services/operator/tests/loopback_latency.rs`, this document.
- **Effect:** none; establishes the baseline and the acceptance harness.
- **Tests:** loopback bench (ignored by default).
- **Security:** read-only `/v1/info` GETs; no secrets in data.
- **Deploy:** nothing.

**WP1: Placement model.** Client. **Done in this branch (the code slice).**
- **Files and APIs:**
  - `crates/storage/src/topology.rs`: `OperatorTopology`, `OperatorTier`, `address_tier`.
  - `crates/storage/src/pool.rs`: `MultiOperatorPool::with_topology` and `topology`; `fetch_object_from_any` uses tiers; quorum adds the placement check.
  - `crates/storage/src/error.rs`: `PlacementDeficit`.
  - `apps/cli/src/tui/app.rs`: `operator_scope` uses the shared model.
- **Effect:** none by itself. It makes WP3 and WP5 safe.
- **Tests:**
  - Unit tests in `topology.rs`.
  - `crates/storage/tests/placement_latency.rs`: placement deficits, historical count unchanged without a topology, tiered reads (local 1 ms → regional 5 ms → offsite 245 ms on the paused clock), the round-trip model.
  - TUI test `operator_scope_matches_the_pool_read_preference`.
- **Security:** tightens quorum (opt-in).
- **Other replica counters (closed on `feat/wp5-quorum-ack`):** `recovery-key
  backup` (`apps/cli/src/commands/recovery_key.rs`), `audit` (`audit.rs`,
  `apply_placement_rule`) and dashboard finality (`dashboard/finality.rs`,
  `present_and_independent`, which adds an `independent` field) now count
  failure domains with `OperatorTopology::independent_replicas` under a
  declared topology. Without one they behave exactly as before.
- **Rollback:** unset `CIPHERVAULT_OPERATOR_REGIONS` or revert the commit.
- **Deploy:** nothing (client only).

**WP2: Measure candidate regional sites.** Research/infra. 0.5 day of work plus a week of elapsed sampling.
- **Method:** run `operator_baseline.py --hosts <candidate test endpoints>` against temporary endpoints in 3–5 candidate regions or colos. Sample at several times of day for at least 7 days.
- **Acceptance:** two sites in distinct failure domains (different providers, or same provider in distinct metros). **Threshold re-derived by WP10 (§4.5) — an input for the owner's provider and budget decision:** r p95 ≤ ~7 ms keeps the 100 ms resident-ack SLO reachable; r p95 ≤ 25 ms (the previous figure) only supports the interim 400 ms SLO (CLI cold path needs ≤ ~18 ms for that). State which SLO the chosen sites are being bought for when accepting them.
- **Needs from the owner:** choice of providers and budget. Temporary endpoints need cloud credentials, which this session does not have.
- **Deploy:** throwaway test endpoints only.
- **Measured 2026-12-07 (temporary GCP e2-micro endpoints running the
  pinned operator binary, created and deleted the same day):** warm
  RTT from this workstation was Madrid 141 ms (p95 161, ping avg 136),
  Johannesburg 136/231 (ping 131, jittery), Paris 151/177, London
  159/183, Frankfurt 162/190. **No GCP region comes close to either
  acceptance threshold from here** — a GCP-only regional pair would
  put the resident quorum ack at roughly 0.85–1.0 s, beating today's
  ack-all but missing both the 400 ms interim and the 100 ms SLO.
  Meeting either threshold needs non-GCP hosting near the user (local
  or regional providers) or accepting the higher latency as the
  interim. Owner decision pending; no endpoints were kept.
  A no-account follow-up measured TCP connect (≈1 RTT) to other
  hyperscaler front doors from the same workstation: AWS Cape Town
  107 ms p50 (best), Spain 146, OCI Madrid 153, Milan 161, OCI
  Johannesburg 209, AWS UAE 251 (Bahrain unreachable). Still ≥4× over
  either threshold: from Bibiani, Ghana, only hosting inside Ghana
  (Accra, if routing stays in-country) plausibly reaches ≤25 ms.

**WP3: Regional operator pair.** Infrastructure. 2–3 days.
- **Files:** `scripts/gcp/deploy-operators.sh` (or the chosen provider's equivalent) plus R5c rollout, a Caddy config with ACME, `scripts/gcp/mesh-node.sh`, `scripts/gcp/set-operator-flags.py` (witness), `docs/OPERATOR_PLAYBOOKS.md`.
- **Steps:** enroll the vault's devices; distribute pins; add to `operators.json`; declare `regional@<domain>=` in the topology.
- **Effect:** reads served at r. Writes do not improve until WP5, because the push still waits for offsite.
- **Measure:** `operator_baseline.py` against the new nodes (cold and warm); TUI scope column.
- **Tests:** restore drill from the regional pair; one-node-down drill; rollback by removing from `operators.json` and the topology (the extra ciphertext copies are harmless).
- **Security:** two new pinned identities; enrollment on both.
- **Needs:** cloud credentials, DNS records and TLS for two hostnames, and **explicit owner approval** (production change).
- **Deploy:** both nodes healthy and meshed before WP5 is enabled.

**WP4: Client connection hygiene.** Client. 1–2 days. **Implemented on
`feat/wp4-connection-hygiene`** (`5b6ffb3`, `5ddcd91`, `53f28e6`, `ce21d3c`),
verified locally only. Results in §4.2.
- **Files:**
  - `apps/agent/src/watcher.rs`: one long-lived `MultiOperatorPool` / `reqwest::Client` across syncs.
  - `apps/cli/src/commands/push.rs`: preconnect (`get_info` to every operator) concurrently with chunking and encryption.
  - `Cargo.toml`: reqwest `http2` feature, which updates `Cargo.lock`.
- **Effect:**
  - Minus 2 RTT (about 480 ms WAN) per agent sync when syncs are under 90 s apart.
  - Minus 2 RTT plus DNS per push when local work overlaps the handshakes.
  - Minus 2 RTT on multi-object pushes over HTTP/2.
- **Measure:** add the elapsed replication time to `PUSH_OK` / `WATCH_SYNC_OK` activity JSON; loopback bench `push_3_replicas_reused_pool` against `push_3_replicas_fresh_pool`.
- **Tests:** a paused-clock test that a reused pool skips handshakes (needs a handshake-cost hook in `DelayTransport`); HTTP/2 conformance leg in `services/operator/tests/transport_conformance.rs`.
- **Security:** the h2 dependency surface (client side only).
- **Deploy:** nothing server-side.
- **As built:**
  - **Agent:** `OperatorConnectionCache` (`crates/storage/src/pool.rs`)
    keeps one `reqwest::Client` per watcher and hands each sync a fresh
    `MultiOperatorPool` over it (`MultiOperatorPool::with_http_client`).
    It is rebuilt when the operator list or `CIPHERVAULT_OPERATOR_PINS`
    changes. Pins, vault scope, account identity, trace ID and voucher stay
    per sync, as before, and every replication fetches and checks each
    operator identity again.
  - **Push:** `MultiOperatorPool::preconnect` is spawned before signing and
    capture, on the pool that replication then uses. It sends only an
    anonymous `GET /v1/info`. It is skipped with `--local`, when the
    operator configuration fails to load (the error still surfaces after
    the local commit, as before) and when `--replicas` exceeds the operator
    count. A warm-up still running after replication is aborted.
  - **HTTP/2:** the workspace reqwest dependency gains `http2`. `Cargo.lock`
    only adds `h2` (0.4.20, already locked through hyper) to reqwest's
    dependencies. The feature also reaches the operator and account
    services' outbound reqwest clients, which may now negotiate h2 with TLS
    peers that offer it.
  - **Measure:** `replication_ms` on `PUSH_OK` and `WATCH_SYNC_OK`, plus
    `connection_pool_reused` on `WATCH_SYNC_OK`; the bench case
    `push_3_replicas_cached_connections`. The `Replication:` line that
    `push` prints no longer includes the audit anchor.
- **Deviations from the plan:**
  - No paused-clock `DelayTransport` hook. Two storage unit tests count real
    TCP connections on a loopback HTTP stub instead (§4.2).
  - No HTTP/2 conformance leg. `transport_conformance.rs` passes unchanged
    (36 tests) with `http2` enabled, but its HTTP leg is plain HTTP on
    loopback, so it still speaks HTTP/1.1. h2 is only negotiated over TLS,
    and no local test provides a TLS endpoint, so **h2 against Caddy is not
    exercised**.
- **Not done:** the agent does not preconnect, so a sync more than 90 s
  after the previous one still reconnects; it could warm up during its
  debounce window. The audit anchor after a push, left out of WP4, was
  fixed after it: it reuses the push's pool and contacts the operators
  concurrently (§2).

**WP5: Quorum-first acknowledgement with a durable outbox.** Client. 3–5 days.
- **Files:**
  - `crates/storage/src/pool.rs`: new `replicate_until_durable` returning `(durable receipts, pending endpoints)`; keep `replicate_and_verify` as wait-for-all.
  - `crates/local-store` (per-endpoint outbox table keyed by snapshot and endpoint, written before the ack).
  - `apps/cli/src/commands/push.rs`: output "Durable (2/2 regional) · offsite pending 0/3".
  - `apps/agent/src/watcher.rs`: drain the outbox.
  - `apps/cli/src/tui/app.rs`: per-endpoint lag.
- **Enablement:** only with a declared topology. Behind `--ack quorum` until a soak passes; the default stays `--ack all`.
- **Effect:** ack = the k fastest independent domains, about 14–19 × r instead of 14–19 × 240 ms.
- **Measure:** paused-clock test (ack at the k-th fastest domain); WAN measurement once WP3 exists.
- **Tests:**
  - Crash after ack (outbox persists, drains on restart).
  - One regional down (ack waits for the offsite domain).
  - Both regional down.
  - Placement deficit never acknowledged.
  - Rollback via `--ack all`.
- **Security:** the durability window becomes explicit and visible. The placement rules from WP1 are mandatory.
- **Deploy:** WP3 live.
- **As built on `feat/wp5-quorum-ack`** (verified locally only):
  - **Pool:** `MultiOperatorPool::replicate_until_durable` returns a
    `DurableReplication { receipts, independent, pending }`.
    - Every operator's whole pipeline runs independently, authentication
      included. A slow far operator's handshake no longer gates the near
      ones, as `authenticate_all` does for wait-for-all.
    - It returns at the first moment `required` verified, read-back
      receipts sit in distinct off-host failure domains. In-flight
      pipelines are then dropped and listed in `pending`.
    - Without a declared topology it refuses with
      `StorageError::QuorumAckNeedsTopology`.
    - If the configured operators can never reach `required` domains, it
      fails before sending anything (`PlacementDeficit`). It also fails as
      soon as failures make the quorum unreachable, rather than waiting for
      the last operator.
  - **Replay safety:** draining replays the full pipeline. Objects pass the
    proof-of-storage dedup, and the operator treats an exact-duplicate
    recovery append, head included, as a no-op
    (`services/operator/src/state/methods_recovery.rs`). Recovery selects the
    head by ancestry, not log order (`crates/recovery/src/trust.rs`
    `select_head`), so late offsite heads are harmless. The cost is one extra
    lease per replay.
  - **Outbox:** the `offsite_outbox` table (`crates/local-store/src/db/outbox.rs`),
    created on open with no schema-version bump.
    - `record_durable_ack` writes the rows and marks the upload completed in
      one transaction, before `push` prints anything about durability.
    - Rows protect their snapshot from `prune`.
    - `supersede_offsite_ancestors` clears an endpoint's older rows once it
      holds a newer head, mirroring `supersede_pending_ancestors`.
  - **Push:** `ciphervault push --ack quorum` (default `--ack all`). It bails
    after the local commit when no topology is declared; the snapshot stays
    queued.
    - It prints `RemoteDurable (k/k independent replicas … quorum-first)` and
      an `Offsite:` line, and records `ack`, `independent_replicas` and
      `offsite_pending` on `PUSH_OK`.
    - The audit anchor is **deferred** in this mode, because anchoring waits
      on every operator. It is still available through
      `ciphervault agent-log anchor` or any `push --ack all`.
    - A `push --ack all` also clears superseded outbox rows, so it doubles as
      the manual catch-up.
  - **Agent:** `VaultWatcher::drain_offsite_outbox` runs on the existing
    30 s retry cadence, after `retry_pending_uploads`.
    - It replays each row to its endpoint alone (a one-operator pool,
      wait-for-all, no placement rule) and handles at most
      `OFFSITE_DRAIN_BATCH` = 8 rows per pass.
    - Endpoints take turns, one row each, starting with the one tried longest
      ago. An endpoint that fails gives up its other turns in that pass, so an
      operator that is down delays only its own rows.
    - It logs `OFFSITE_SYNC_OK` with `lag_secs`, and `OFFSITE_DROPPED` for
      rows whose endpoint is no longer configured.
  - **TUI:** an `Offsite` line on the overview (`N owed · oldest …`,
    `retrying` count), amber from 15 minutes and red from 1 hour, shown only
    while something is owed.
  - **Tests:** `crates/storage/tests/placement_latency.rs`:
    - the ack lands at the second-fastest independent domain (80 ms, against
      2.4 s for wait-for-all, on the paused clock)
    - one regional down; both regional down
    - up-front and early placement or quorum deficits
    - refusal without a topology
    - an outbox-style replay that completes the pending operator

    Local-store tests cover the atomic ack, survival across a reopen
    (crash), the prune guard and per-endpoint supersession. There are also a
    TUI render test and a finality placement test.
- **End-to-end coverage (added by WP10, §4.5):** `apps/cli/tests/emulated_wan.rs`
  drives the real binary's `push --ack quorum` against real in-process
  operators behind delay proxies: quorum ack and outbox queueing,
  kill-after-durable-line, partitions, drain retry/restart, and
  `--ack all` rollback.
- **Not done or not proven:**
  - The agent's own captures still use wait-for-all. Only the drain is new.
  - The durability window is only as short as the agent's uptime: with no
    agent running, rows wait for the next agent or a `push --ack all`.
  - WAN numbers need WP3.

**WP6: Protocol v2, fewer round trips.** Operator plus client. 1–2 weeks.
- **Files:** `services/operator/src/{lib.rs,handlers.rs,state/*}`; `crates/storage/src/{transport.rs,client.rs,pool.rs}`; `MemoryTransport`; `services/operator/src/swarm/transport.rs` (P2P leg).
- **New endpoints (negotiated through `/v1/info` `supported_version`):**
  - Session issuance that returns the signed identity.
  - Put-if-absent with a proof-of-storage receipt.
  - Lease commit that accepts client nonces and returns signed readback proofs.
  - Ordered batch append that returns sequence numbers and the discovery view.
- **Effect:** about 14–15 to 4–5 round trips per push. It must also cut the
  measured write-path floor (about 5 ms per write request on loopback, §4.1)
  by doing fewer durable writes and signatures per push.
- **Measure:** first profile the write handlers with per-route
  `Server-Timing` on loopback. Then the same paused-clock test with the new
  count, and the loopback bench.
- **Tests:** dual-transport conformance (HTTP, memory, P2P); a v1 client against a v2 operator and the reverse; replay tests (nonces must stay client-fresh).
- **Security:**
  - Readback proofs must use fresh client nonces, so R04 is not weakened.
  - Batch append must keep per-record authorization and ordering.
  - No 0-RTT.
- **Deploy:** v2 on **every** operator before clients prefer it; clients fall back to v1.
- **As built on `feat/wp6-protocol-v2`** (verified locally only; timings in
  §4.3):
  - **Negotiation.** `OperatorInfo.features` carries `FEATURE_PUSH_V2 =
    "push-v2"` (`crates/storage/src/types.rs`). It is not in
    `identity_signing_bytes`, so pre-v2 identity signatures still verify.
    Unsigned is safe: stripping the flag downgrades that operator to v1,
    the full-guarantee protocol, and forging it onto a v1 operator makes
    the v2 calls return 404, which the client treats as "use v1".
    `supported_version` is unchanged.
  - **Identity in the challenge.** `ChallengeResponse.operator_info`
    carries the signed identity, saving `GET /v1/info`. The client
    verifies it exactly like `/v1/info` (pin configuration, signature,
    expiry, hybrid advertisement, pinned key) in
    `crates/storage/src/client.rs` (`verify_info`,
    `check_pin_configuration`, `session_or_fetched_info`). This saving
    applies to the v1 pipeline too, so a v1 push against a v2 operator
    costs 9 sequential requests per operator for the minimal case, not 10.
  - **`POST /v2/objects/presence`** (`post_objects_presence`): 1–1024
    `{cid_hex, nonce_hex}` items in, signed `ProofOfStorageReceipt`s for
    held objects plus `missing` out. Auth is a vault session with read
    permission; the anonymous recovery token is not accepted. Each object
    is proven once, over the last nonce given for it. A batch covering more
    than 128 MiB of stored objects (`MAX_POS_BATCH_BYTES`) gets 413; the
    client's 256-object batches stay well below that.
  - **`POST /v2/recovery/{locator}/records`**
    (`post_recovery_records_batch`): ordered append of 1–64 records, each
    authorized exactly as in v1 (`append_recovery_record_with_voucher`),
    continuing past a rejected record, returning per-record
    `{sequence|error}` plus `present`. Auth is bearer plus
    `require_session(true)`. `present` is computed from
    `state.get_recovery_records`, the same on-disk log the anonymous GET
    serves, but it is still the operator's own claim, exactly as v1's
    discovery readback was.
  - **Client pipeline** (`replicate_to_single_operator_v2` in
    `crates/storage/src/pool.rs`): presence in batches of 256, plain
    `put_object` uploads in groups of `object_concurrency`, then — only
    after every upload completes — fresh nonces are drawn and the lease
    commit runs concurrently with a batched readback for exactly the
    uploaded objects, then one ordered recovery batch. Warm round trips:
    4 + ⌈n/256⌉ + ⌈u/c⌉ (§2). A push with more than 64 recovery records
    including the head stays on v1.
  - **R04 readback.** Nonces always reach the operator in a later request
    than the data: for already-held objects the presence nonce is later
    than the earlier push that stored them; for new objects the readback
    nonces are generated after all PUTs complete. An earlier draft
    returned a proof from the PUT itself (`X-CipherVault-Pos-Nonce`);
    that was rejected and removed, because a nonce arriving with the
    data can be answered from the request body without storing anything.
  - **Lease endpoint unchanged**, deviating from the plan's "lease that
    accepts nonces": the readback overlaps the lease instead, which
    reaches the same round-trip count without a new lease format.
  - **Per-operator negotiation**, deviating from §10's original "only
    when every operator in the quorum advertises it" and from the Deploy
    line above. Each operator's guarantees are identical on either
    pipeline, so one push may use v2 for some operators and v1 for
    others. Any v2 step answered 404/405/501 restarts that operator on
    the unchanged v1 pipeline (every v2 step is idempotent, so this is
    safe). `CIPHERVAULT_PUSH_PROTOCOL=v1` forces v1 everywhere (the
    client rollback switch).
  - **P2P stays on v1.** `services/operator/src/swarm/serve.rs` sends
    `operator_info: None` and the transport defaults answer 501
    (`push_v2_unsupported`), which triggers the fallback. Note the P2P
    `GetInfo` shares the HTTP descriptor, `push-v2` included; only the
    transport's 501 keeps P2P on v1, at the cost of one failed call.
  - **Rate limits.** The push no longer issues the anonymous recovery
    read (60/min tier, §8) on the v2 path, because the batch response
    carries discovery presence. The two routes sit under the global
    limiter only; `classify_route` maps them to `pos_challenge` and
    `recovery`.
  - **Tests.** Paused-clock counts, fallback, stale-proof rejection and
    nonce order in `crates/storage/tests/placement_latency.rs`
    (`push_v2_single_object_costs_six_round_trips_per_operator`,
    `push_v2_falls_back_to_v1_when_the_transport_cannot_serve_it`,
    `push_v2_rejects_storage_proofs_over_another_nonce`,
    `push_v2_shortens_the_quorum_first_ack`,
    `push_v2_readback_nonces_are_fresh_and_sent_after_the_upload`);
    `case_push_v2_calls` over HTTP, memory and P2P (501) in
    `services/operator/tests/transport_conformance.rs`; unsigned-features
    and v1/v2 JSON cross-parsing in `crates/storage/src/types.rs`. The
    write handlers were profiled at the state layer
    (`operator_write_path_costs`, §4.3), not with per-route
    `Server-Timing`.
  - **Not proven:** see §11 (no WAN measurement, no e2-micro write path,
    upload concurrency unchanged, strict-auth not benched).

**WP9: Operator write-path floor and the 10 s stall.** Operator. (Out of
numeric order: split off WP6's "not profiled" tail once §4.3 existed.)
**Implemented on `feat/wp9-write-path`** (on `feat/wp6-protocol-v2`),
verified locally only. Measurements and verdicts in §4.4.
- **Attribution, in one line each.** Proof of storage on Windows is its
  `fs::read` (hash 0.005 ms, legacy sign 0.03 ms); the duplicate-append
  cost is the first open of a just-written log, not the scan (2–3 µs per
  record). Both vanish on Linux. The stall is the same read penalty at
  10 s scale, inside one readback request (§4.4).
- **Files:**
  - `services/operator/src/state/methods_ledger.rs`:
    `generate_pos_proof_timed` and `PosProofTimings` (measurement only;
    the proof is unchanged).
  - `services/operator/src/state/methods_recovery.rs`:
    `RecoveryAuthState::absorb`, `RecoveryAuthCache`,
    `append_recovery_record_timed` and `RecoveryAppendTimings`; the
    append path now consults the cache; `restore_interrupted_rewrite`
    reports whether it restored.
  - `services/operator/src/state/mod.rs`: the `recovery_auth_cache`
    field and timing-type re-exports.
  - `services/operator/src/state/methods_chain.rs`: cache init in the
    constructor.
  - `services/operator/tests/loopback_latency.rs`: phase splits,
    log-length scaling (1/16/64/256), the hybrid suite, and
    `push_stall_hunt` (300 fresh-pool v2 pushes, trace IDs).
- **As built:** a per-locator cache of derived authorization state in
  `OperatorState`, used only while the log's on-disk length equals the
  cached committed offset. Successful appends fold the new record into
  the cached state with the same derivation a scan uses. Compaction
  and expiry invalidate on entry; restores of an interrupted rewrite
  invalidate wherever they can happen (append, compaction, expiry,
  and both read paths); the cache is memory-only, so a restart is a
  full scan. Bounded at 64 locators, LRU-evicted, one record digest
  per cached record.
- **Security argument.** The cache is derived data, never a source of
  truth. What is cached is exactly the tuple a full scan derives
  (registered recovery key and suite, authorized device/certificate
  keys, present-record digests, count, committed offset), built by one
  shared fold. The scan that populates it folds **every** record,
  including the one being duplicated — an early version skipped it,
  cached an authorization-less state, and the equivalence test below
  caught it. A hit requires the log length to still equal the cached
  offset, checked under the locator stripe; duplicate detection by
  digest can therefore skip only a record already in the log. Any
  doubt — restored log, compaction, expiry, torn tail (length
  mismatch), eviction, restart — rescans, and torn-tail repair on a
  duplicate append still runs on that path. A second process rewriting
  the same data directory concurrently was never supported and stays
  out of scope.
- **Not built, by design:** one scan per v2 batch as a separate
  refactor (the cache gives the batch one scan plus O(1) hits without
  holding a scan across the batch); any PoS change (on Linux the read
  is 0.05 ms; R04 unchanged); batched proof signing for the hybrid
  suite (about 0.7–1.1 ms/proof) — a protocol change: one signature
  over a batch digest list, needing design review because receipts
  are individually verifiable today; any stall "fix" — the cause is
  the Windows filesystem, not code any timeout may hide.
- **Tests:** `recovery_auth_cache_matches_full_scan_decisions`
  (genesis absent, forged certificate, foreign head and caller, valid
  repeats, duplicates), `recovery_auth_cache_rescans_on_torn_tail_restart_and_restore`,
  `recovery_auth_cache_concurrent_appends_serialize`, plus the full
  pre-existing authorization, compaction and expiry suites passing
  with the cache active. `push_stall_hunt` is the stall's regression
  bench case (ignored).
- **Not proven:** the Linux numbers are Docker-on-WSL2 on this
  desktop, not an e2-micro; which Windows component charges the
  first-open penalty (and its 10 s extreme) was not traced, only
  isolated to the file read; strict-auth mode is still unbenched;
  nothing here has run against the public fleet.
- **Deploy:** server-side only, effective per operator once it runs
  this build (R5c, owner approval). Rollback: previous image; the
  cache is memory-only and the log format is unchanged.

**WP10: Emulated-WAN acceptance harness for WP5 and WP6.** Tests only.
**Implemented on `feat/wp10-emulated-wan`** (on `feat/wp9-write-path`),
verified locally only. Measurements in §4.5.
- **Files:** `apps/cli/tests/emulated_wan.rs` (fleet fixture, correctness
  tests, ignored latency matrix and durability-window benches) and
  `apps/cli/tests/common/wan_proxy.rs` (loopback delay/partition proxy).
  No production code changed; no test-only knobs in production paths.
- **Proved end to end (emulated):** quorum ack only at k distinct
  off-host domains with offsite visibly queued; crash immediately after
  the durable line loses nothing (outbox persisted atomically before
  the ack is printed); pull from the regional pair alone at ack time;
  partitions move or refuse the ack and retry drains with visible
  state; `local=` never counts; `--ack all` is the rollback and manual
  catch-up. Durability window with the agent drain at its 30 s cadence:
  ≤ one cadence plus one offsite replication (measured p50 31.2 s,
  phase-locked samples, §4.5).
- **Model check:** resident cells fit §2's counts through real HTTP
  (ack-all flat, residuals within ±20 ms in almost every cell); CLI
  cells fit the same counts plus a 143–215 ms process floor. Windows
  filesystem stalls and the in-process shared `bounded_io` cap
  contaminate quorum-cell tails on this machine; both are reported in
  §4.5, neither is hidden by retries.
- **r_max (input to WP2):** 100 ms needs r p95 ≤ ~7 ms and the resident
  path; a cold CLI cannot meet it at any r here. 400 ms needs ≤ ~32 ms
  warm / ≤ ~18 ms cold-with-TLS for CLI, ≤ ~57 ms resident. WP2's
  acceptance is split accordingly (§9 WP2, §5).
- **Not proven:** everything is emulated — no TLS, DNS, loss,
  congestion, strict-auth or e2-micro measurement; the Linux matrix
  ran once in Docker-on-WSL2 after WP10 (correctness green after a
  keystore-provisioning fix to the harness; matrix consistent with
  Windows where clean, CLI floors container-bound); mixed v1/v2
  operators under latency (case (g)) rely on the existing fallback
  tests. This suite is the acceptance run to point at real
  WP3 endpoints before any default flips (§10).

**WP7: Parallel chunk fetch for `pull`/`recover`/`run`.** Client. **Done in this branch.**
- **Files and APIs:**
  - `crates/storage/src/pool.rs`:
    - `MultiOperatorPool::fetch_objects_from_any(cids, concurrency)` is all or nothing.
    - `fetch_each_object_from_any` returns one outcome per CID.
    - Both run a bounded `FuturesUnordered` window. `DEFAULT_FETCH_CONCURRENCY` is 8, clamped to 1–32.
    - Each object still goes through `fetch_object_from_any`, so the nearby-tier preference and the per-copy digest check are unchanged.
    - Results come back once per distinct CID, in request order, whatever order the reads finish in.
  - `apps/cli/src/commands/restore.rs` (`cmd_pull`) and `recover.rs` use `fetch_objects_from_any`. One chunk that no operator serves with a matching digest still fails the whole pull or recovery. `restore` reads only the local store and is unchanged.
  - `apps/cli/src/commands/run/mod.rs` uses `fetch_each_object_from_any`, so `run` still reports how many chunks are missing.
- **Effect:** N missing chunks cost ⌈N/8⌉ round trips instead of N. For example, 40 chunks at 240 ms drop from 9.6 s to 1.2 s (model). `recover` now fetches a chunk shared by several files once instead of once per file.
- **Tests** (`crates/storage/tests/placement_latency.rs`, paused clock):
  - `missing_chunks_cost_ceil_n_over_c_round_trips`: 40 chunks at 240 ms take exactly 40, 14, 5 and 2 round trips at concurrency 1, 3, 8 and 32. Concurrency 0 acts as 1 and 64 as 32. Repeated CIDs are fetched once.
  - `batch_fetch_keeps_nearby_reads_and_request_order`: chunks with a local copy finish in 1 ms. A mixed batch returns in request order even though its reads finish out of order.
  - `one_missing_or_corrupted_chunk_fails_the_whole_fetch`:
    - A corrupted only copy fails the batch in its first window, and the error names the CID.
    - A missing chunk fails the batch the same way.
    - A good copy on another operator still wins over a corrupted one.
    - The tolerant variant reports exactly the bad CID.
  - Unit test `batch_fetch_order_is_first_appearance_without_duplicates` in `pool.rs`.
- **Security:** nothing new. Every copy is still digest-checked, and a partial pull or recovery is still impossible.
- **Not covered: operator rate limits.**
  - The operator's per-client flood guard defaults to 600 requests a minute (`CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN`, `services/operator/src/lib.rs`), and every fetch races every operator.
  - At 240 ms the old loop made at most about 250 object reads a minute. Eight at a time can reach about 2,000.
  - So a pull or recovery with more than about 600 missing chunks can get 429 responses within a minute. The GET retry (3 attempts, 100 + 200 ms backoff) does not wait out the window, so such a batch fails as a whole where the slow loop finished.
  - Before large restores rely on this, lower the concurrency or pace by `Retry-After`.
- **Not measured:** WAN wall time. The CLI's reqwest client has no `http2` feature, so the first window opens up to 8 new connections per operator, a one-time cost of about 2 extra round trips (TCP and TLS). WP4's HTTP/2 removes that.
- **Deploy:** nothing (client only).

**WP8: Operational hygiene.** Infra and docs. Half a day.
- Reconcile the deployed Caddyfile with the repository.
- Check `/metrics` exposure.
- Raise A-record TTLs.
- Ship `Server-Timing` (already on PR #151) in the next operator release, so production handler time is observable.
- **Needs** owner approval (DNS and fleet changes).

**Order:** WP1 → WP2 → WP3 → WP5 is the critical path that changes physical
distance and quorum placement. WP4 and WP7 can run in parallel. WP6 comes after
WP5, to reach the 100 ms target. WP8 at any time.

## 10. Rollout and rollback

- **WP1:** client-only and opt-in. Rollback: unset the variable or revert.
- **WP3:**
  - Add the nodes as read-preferred first, with the topology declared but no
    ack change.
  - Run a restore drill from the pair, then use them in pushes (still
    wait-for-all).
  - Rollback: drop them from `operators.json` and the topology. Their
    ciphertext copies expire with their leases.
- **WP5:**
  - Ship behind `--ack quorum` (default `--ack all`) and soak with the agent
    for one week, watching outbox lag in the TUI.
  - Before the soak, rerun the WP10 harness (`emulated_wan`, §4.5)
    against the real WP3 endpoints — it is the acceptance suite for the
    ack semantics — and only then flip the default, solely for declared
    topologies.
  - Rollback: `--ack all`. Existing outbox entries keep draining.
- **WP6:**
  - Operators first (R5c, with rollback images kept as for 1.0.38), then
    clients. As built, clients negotiate **per operator**: an operator that
    advertises `push-v2` is pushed to over v2, the others over v1, in the
    same push. Each operator's guarantees are identical either way, so a
    mixed fleet needs no flag day (deviation from the plan below, §9).
  - Rollback: set `CIPHERVAULT_PUSH_PROTOCOL=v1` on clients, or roll
    operators back to the previous image; clients then use v1
    automatically (a v2 call answered 404/405/501 falls back).

## 11. Not measured or not proven

- **RTT to any regional site.** No regional node exists. Every regional number
  above is a formula in r.
- **Push latency against the public fleet.** Not run, because it writes to
  production. The round-trip model is pinned by a paused-clock test and by
  the code; absolute WAN push time is extrapolated, not observed.
- **LAN tier latency.**
- **The Rust client's own TLS handshake cost** (rustls) and its HTTP/2 or
  HTTP/3 behaviour. Measured here with Schannel curl and a Python TLS probe
  only. WP4 enables HTTP/2 in the client, but no local test negotiates it
  (§9), so h2 against Caddy is untested.
- **Production handler time.** No `Server-Timing` on v1.0.38, and `/metrics`
  was deliberately not probed.
- **Deployed Caddy configuration** (keep-alive and idle timeouts are inferred
  only from the reuse test: at least 100 s).
- **Variance.** One 21-minute window, one network, one time of day, one
  workstation. p99 values from n = 30 are rough, and p95 from n = 10 (DNS) is
  indicative only.
- **Agent cold-pool cost.** Established from code, not measured.
- **WP4's WAN effect.** The savings in §4.2 are a model. Loopback cannot
  show them, and no push or sync ran against the public fleet. The
  `replication_ms` field exists to observe them.
- **The loopback stalls of 7.7–10.1 s** (§4.2) are attributed in §4.4 to
  a Windows file-read stall inside the readback proof (one request span
  of 10 032 ms; a 10.03 s state-layer read with no HTTP). Which Windows
  component charges it was not traced, it does not occur on Linux, and
  it still recurs on this workstation.
- **The loopback numbers** come from legacy security mode, with all three
  operators and the client sharing one desktop, one disk and one runtime.
- **The per-request write cost** is attributed by phase on Windows and
  on Docker-on-WSL2 Linux in §4.4, but it is not measured on
  e2-micro-class hardware or real operator disks, and not under
  strict-auth mode. Hybrid signing at about 0.7–1.1 ms per proof is the
  largest remaining CPU cost WP9 found; batching it is an undesigned
  protocol change.
- **WP6 over the WAN.** No v1-versus-v2 push ran against any remote
  operator. The 1.4–1.7 s figure in §2 is the round-trip model at the
  measured 240 ms RTT, not an observation.
- **WP6 upload concurrency.** Still the v1 default (4), so a first
  minimal push costs 7 round trips, not 6. Raising it is a client tuning
  change, not a protocol change, and is untested against operator limits.
- **Strict-auth mode is not benched.** Every loopback number, §4.3
  included, is legacy security mode (no enrollment lookups).
- **WP10 is emulation, not a WAN measurement** (§4.5): no TLS, DNS,
  loss or congestion behavior, no e2-micro timing, and five operators
  sharing one process (including its global I/O cap). Its r_max table
  is a model fitted to emulated cells on Windows with stall-tainted
  tails, to be re-run against real WP3 endpoints.
