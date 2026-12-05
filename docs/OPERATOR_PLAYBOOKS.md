# CipherVault Operator Playbooks

For humans running `ciphervault-operator`. Companion to
`docs/DEPLOYMENT_RUNBOOK.md` (provisioning) and `docs/API_REFERENCE.md`.

## 1. Restart

`systemctl restart ciphervault-operator` (or restart the container).
What resets:

- **Voucher spend ledger**: persisted (`voucher-ledger.json`, atomic +
  fsync, ADR-007). Spend survives restarts — post-restart quota reuse
  is NOT expected. If vouchers re-spend after a restart, look for a
  corrupt-ledger backup (`voucher-ledger.corrupt-*` in the data dir)
  and the `operator voucher ledger ... is corrupt` stderr line; the
  node starts empty in that case and vouchers re-pin terms on next use.
- **Repair budget** (memory-only token bucket): refills to full
  (8 MiB burst). No action needed — rate limiters reset by design.
- **Sessions/challenges/identities/routing/approvals/checkpoints**:
  persisted (fsync + atomic rename, secret stores 0600); they survive.

Verify: `curl $OP/healthz` → `{"status":"ready",...}`, then
`ciphervault doctor` from a linked workstation.

## 2. Mesh the routing tables

New or replaced nodes must be announced to every peer, or heartbeats
from unknown senders are ignored and repair cannot push:

```sh
ciphervault peers --mesh
```

This fetches each operator's public `/v1/peers/self` descriptor
(fresh same-second signature) and POSTs it to every other node's
`/v1/peers/announce`. Re-run after any membership change.

`ciphervault peers --mesh` sends one service token to every target. The
public fleet uses a different token per node, so mesh it target-local
instead: on each box, announce the other two nodes to itself with its
own token (read from the box `.env`, never printed):

```sh
# on op1; op2 and op3 likewise with their two peers
sudo bash scripts/gcp/mesh-node.sh https://op2.cipherv.online https://op3.cipherv.online
```

Route lifetime: an entry stays while its newest proof of life is under
24 h old. From 1.0.38, a verified heartbeat (signed by the routed key)
counts as proof of life and is persisted at most hourly, so a live mesh
no longer decays. Before 1.0.38 only the announce timestamp counted, so
every mesh expired 24 h after it was run and heartbeats fell back to
`unknown_sender` (the 2026-11 fleet state). Re-mesh after adding or
replacing a node, or after a node was down for more than 24 h.

## 3. Issue a write voucher

```sh
export CIPHERVAULT_OPERATOR_SERVICE_TOKEN=<token from the vault>
ciphervault voucher issue <64-hex holder pk> <quota-bytes> --ttl 3600 \
  --operator https://op1:8201
```

Output is the signed JSON voucher; hand it to the holder out of band.
Vouchers are bearer capabilities (ADR-002): possession authorizes up to the
quota until expiry.

Per-user cap: a holder with many vouchers could otherwise chain grants
into unbounded disk. `--user-quota-bytes <n>` sets a uniform lifetime
cap per holder key (0 = unlimited, the default); spend aggregates
across all of a holder's vouchers and over-quota writes get 429, same
as voucher exhaustion. Holder totals persist in `voucher-ledger.json`
and survive restarts; voucher expiry frees the voucher entry but never
refunds the holder (the bytes stay on disk).

## 4. Quarantine a misbehaving peer

1. Add its PeerId to `blocked_peers` (boot config) and restart, or call
   `block_peer` on a live node: refused dials, bootstrap/mDNS skip,
   live-drop of existing connections.
2. Confirm `is_blocked` and watch
   `ciphervault_swarm_repair_bytes_total` for the drop.
3. `unblock_peer` to release. libp2p-swarm 0.48 has no `ban_peer_id`,
   so this is our own layer — verify drops in metrics, not in
   connection state alone.

## 5. Run the chaos gates (Phase 4 exit)

```sh
bash scripts/drill/chaos-10node.sh        # ~10 min, needs docker
```

Boots 10 nodes, meshes routing, then Gate A (kill 3/10 mid-write →
full recovery), Gate B (45 s partition-heal → reconverge), Gate C
(repair bytes under cap, zero 429s at defaults). PASS requires all
three; `--keep` leaves containers for forensics. The Phase 4 gate is
three consecutive green runs.

## 6. Back up / restore the data dir

Back up the whole `--data-dir`: `objects/`, `leases/`, `recovery/`,
`sessions.json`, `challenges.json`, `identities.json`,
`voucher-ledger.json`, routing/approval/checkpoint stores,
`operator.key`, `swarm.key`. Secret stores are 0600 on unix —
preserve modes on restore (`cp -a` / `rsync -p`). Never copy a live
dir without stopping the node first; per-file atomics do not make a
directory snapshot crash-consistent. `voucher-ledger.corrupt-*` files
are forensic copies of unparseable ledgers: archive them with the
backup, do not restore them over the live file.

## 7. Rotate keys

Epoch (vault data) keys:

```sh
ciphervault rekey --check                # report ages (warn past --warn-days, default 90)
ciphervault rekey                        # mint epoch N+1 for new snapshots
```

Old epoch keys are retained so existing snapshots stay readable.
Pre-migration keys report unknown age: rotate once to baseline.
(Runbook R13. Device-key rotation stays manual: new device
certificate ceremony.)

Operator signing keys: stop the node, then boot once with the flag:

```sh
ciphervault-operator --rotate-key --data-dir <dir> [other flags...]
```

The old `operator.key` moves to
`operator.key.previous-<UTC timestamp>` and a fresh key is generated;
the node serves the new identity immediately. Then re-mesh routing
(§2), update any pinned fleet keys (`CIPHERVAULT_TRUSTED_PEER_KEYS`),
and re-issue vouchers — grants under the old issuer key fail closed
(403 issuer mismatch), and old-key leases no longer renew. Verify the
live identity offline any time (binds nothing, exit 0):

```sh
ciphervault-operator --print-identity --operator-id <id> --data-dir <dir>
# <id>=<64-hex pk>
```

TOTP/account keys follow the Secret Manager cutover in runbook R3;
apply the same record-old / cut-over / verify / delete-old discipline
to operator keys.

## 8. Recover a vault on a clean machine

Prepare before disaster:

```sh
ciphervault recovery export                  # view/print the offline kit
ciphervault recovery split -t 2 -s 3 -o ./guardians
ciphervault recovery test --kit <kit> --to <isolated-dir>
```

Restore on the bare machine (reads need no session — ADR-006 — so
only the paper kit is required):

```sh
ciphervault recover --kit <kit> --to <dir>
# or: ciphervault recover --shares g1.txt g2.txt --to <dir>
# fleet moved since the kit was printed? name the current operators:
# ciphervault recover --kit <kit> --to <dir> --via <url1> <url2> <url3>
```

A kit (and every guardian share split from it) keeps the operator
endpoints from when it was printed. After a fleet move, drill with
`ciphervault recovery test --kit <kit> --to <dir> --via <current URLs>`;
run inside the vault, a failed drill without `--via` prints the exact
current endpoints to retry with.

Team restores add `--require-approval`: the command prints an
`EmergencyRecovery` challenge ID (600 s TTL) and broadcasts it to the
federation; a guardian signs with
`ciphervault approve sign <challenge-id> --name <lead>` (see
`ciphervault approve list` / `ciphervault approve status <id>`), and
the restore proceeds once accepted.

## 9. Incident response

- Panic contained: a 500 `{"code":500,"error":"INTERNAL_PANIC_CAUGHT"}`
  (operator) or `"code":"INTERNAL_PANIC_CAUGHT"` (account) means one
  request panicked and was contained — the process stays up. Capture
  the stderr backtrace, file it with route + build version; no restart
  needed for availability.
- Lock poison recovered: `operator lock <name> poisoned; recovering
  ...` (operator) or `account database lock poisoned; ...` (account)
  on stderr follows a contained panic; service continues from
  pre-panic state. Investigate the first panic, not the recovery line.
- 429 flood on writes: voucher quotas exhausting (mesh policy) or the
  repair budget tripping (backfill/storm). Check
  `ciphervault_swarm_repair_bytes_total` against the 8 MiB/s budget
  before touching quotas; do not raise limits mid-backfill.
- Suspected voucher leak: vouchers are bearer capabilities valid until expiry with no
  revocation list — keep TTLs short (default 3600 s). A leaked voucher
  authorizes up to its quota until expiry; let it expire, then
  re-issue tighter. Restart does NOT clear spend (the ledger is
  durable, §1).
- Bad web deploy: promotion probes (`/api/context` version,
  `/api/operators`, `/api/explorer/overview`) roll back automatically
  on mismatch. For a manual deploy, re-run promotion with the recorded
  rollback digests (runbook R4) and confirm the live `/api/context`
  `build_version`.
- Compromised node: quarantine (§4), rotate its operator key (§7),
  re-mesh (§2); treat its old-key leases and vouchers as untrusted
  until re-issued under the new key.

## 10. Admit a community operator (verified join)

Anyone with spare disk and bandwidth can run a node; the fleet admits
them by ticket, not by token handoff (ADR-008). Prerequisites on every
fleet node: `CIPHERVAULT_FLEET_KEY` pinned to the fleet public key (hex).
Without the pin, `/v1/peers/join` fails closed (403) and static fleets
are unaffected.

Joiner (on the new machine):

```sh
ciphervault-operator --operator-id <id> --data-dir ./operator-data \
  --port 8301 --enable-p2p --p2p-bootstrap <fleet-bootstrap-addr> &
ciphervault-operator --print-identity --operator-id <id> \
  --data-dir ./operator-data
# <id>=<64-hex node pk>  -> send the pk to a fleet admin
```

Contributor requests (inbox triage — how joiners arrive):

The preferred joiner path is a join request, not a bare key handoff.
The joiner runs (no token needed — the descriptor self-verifies):

```sh
ciphervault invite apply --node <their-own-endpoint> [--contact "..."] \
  --via https://fleet-node-1:8201 [...]
# prints one request id per fleet endpoint + next steps
```

Each fleet node keeps its own inbox (`join-requests.json` in the data
dir, survives restarts): one record per operator id (resubmits update
in place), 512-entry cap, statuses `pending`/`approved`/`rejected`.
Review it (needs `CIPHERVAULT_OPERATOR_SERVICE_TOKEN`):

```sh
ciphervault invite requests --via https://fleet-node-1:8201
# Inbox <url> (N request(s)): <request-id> <operator-id> <endpoint> [<status>] contact="..."
```

Decide (approve prints the candidate's node key for the offline
ceremony below; the server never mints tickets):

```sh
ciphervault invite decide <request-id> approved --via https://fleet-node-1:8201
# or: ciphervault invite decide <request-id> rejected --via ...
```

Routes: `POST /v1/peers/join-requests` (public submit, pre-auth rate
limited) · `GET /v1/peers/join-requests` (control-plane list) ·
`POST /v1/peers/join-requests/:id/resolve` with `{"decision":
"approved"|"rejected"}` (control-plane: service-token checked; unknown id
404, re-resolving a decided entry 409, any other word 400). Decided
entries are final — review the inbox before resolving.

Admin (fully offline; the seed never leaves this machine). Take the
approved node key from `invite decide` (or a key handed over directly
by a known operator) and mint the ticket:

```sh
ciphervault invite issue <node-pk> --ttl 604800 \
  --fleet-key-file /secure/fleet.seed --out ticket.json
# hand ticket.json to the joiner out of band

# Batch: one 64-hex key per line (blanks/# comments skipped),
# writes a JSON array in file order — split per joiner.
ciphervault invite issue --keys-file joiners.txt --ttl 604800 \
  --fleet-key-file /secure/fleet.seed --out tickets.json
```

Prefer `--out` over shell `>` redirection: Windows PowerShell
`>` writes UTF-16, which older CLI versions reject. (Current
versions read UTF-16 ticket/keys files anyway, but `--out` keeps
the file UTF-8 from the start.)

Ticket SLA: TBD — the fleet admin commits to a turnaround here
before genesis (testnet target: first response within 48 h). Until
then, tickets are rate-limited by admin availability, which is the
deliberate brake on testnet growth (cap 10–25 nodes).

Joiner (present the ticket to each fleet node):

```sh
ciphervault invite join ticket.json --node http://127.0.0.1:8301 \
  --via https://fleet-node-1:8201 https://fleet-node-2:8201
# status "probation": admitted, repair replicas withheld for now
```

Probation and graduation:

- Probationers count as holders and may push repair, but are never
  chosen as repair recipients. Standing is per node: check it with
  `GET /v1/peers/membership` (service token); joiners see their own
  standing in `ciphervault invite refresh` / `ciphervault node standing`.
- Graduation needs time served (`CIPHERVAULT_PROBATION_SECS`, default
  24 h) plus recent liveness: P2P heartbeats count automatically in
  dual mode; HTTP-only joiners re-run `ciphervault invite refresh
  --node ... --via ...` periodically (cron-worthy) until graduated.
- After graduation, promote the node to a full mesh citizen: add its
  key to `CIPHERVAULT_TRUSTED_PEER_KEYS` where the allowlist is used
  and include its endpoint in `ciphervault peers --mesh`.
- Shortcuts: a service-token announce of the joiner's descriptor, or
  `POST /v1/peers/<id>/graduate`, confers full standing immediately.

Grace rejoin (no admin round-trip): a routing entry lapses after 24 h
without refresh, but the membership record survives — so the same
node key may re-present its ORIGINAL ticket and rejoin on its own,
keeping its probation clock and standing. Grace lasts as long as the
ticket itself, so issue long TTLs for real joiners (`--ttl 604800`
= 7 days; the 24 h default barely outlives one lapse). A new
operator id, or a different key, is a new admission and needs a
fresh ticket.

Failure hints: 403 = bad/expired ticket or key mismatch (re-issue);
409 = ticket already spent by a NEW admission (each ticket admits one
node key — the same key rejoining is grace, not 409; issue a fresh
one for genuinely new nodes); 404 on refresh = routing entry lapsed
(re-join with the ORIGINAL ticket while it is valid, then refresh on
a schedule).

## 11. Lease listing and its abuse bounds

`GET /v1/leases?limit=N` (and the P2P `ListLeases` RPC) lets a vault
list its own leases for cross-device confirmation and receipt repair
(CLI: `lease list`, which merges into the local receipt log). The
endpoint is session-scoped AND vault-scoped: the vault comes from the
validated session headers, never from a caller filter, so vaults
cannot enumerate each other. Legacy leases without owner sidecars
(`leases/<lease-id>.owner`, written on create/renew) stay invisible to every
vault rather than leaking.

Abuse bounds, in order of escalation:

- Pagination cap: `limit` must be 1-1000 (default 100); the response
  carries `total` so clients page without refetching everything.
- Kill-switch: set `CIPHERVAULT_DISABLE_LEASE_LIST=1` (also accepts
  `true`/`yes`) and restart; listing fails closed with 403 on both
  transports before any session or crypto work. Lease create/renew
  are unaffected.
- P2P flood: the per-peer RPC rate limiter runs before auth/serve, so
  over-limit callers get a plain 429 without burning session work.
- HTTP flood: every route sits behind a per-client sliding-window
  limiter (default 600 req/min, `CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN`,
  0 disables) that 429s before auth/serve. Client identity is the
  first `X-Forwarded-For` entry (the fleet runs behind local Caddy),
  else the socket IP. Direct-exposure operators accept that clients
  can rotate that header — front with L7 if that matters. If
  `GET /v1/leases` specifically is abused, use the kill-switch above.

Failure hints: 401 = missing/foreign-vault session (each vault sees
only its own sidecars); 400 = bad `limit` or missing vault header;
403 = listing disabled on this node. Locked by
`handlers::tests::lease_list_is_session_scoped_per_vault` (two vaults
plus anonymous) and
`state::tests::lease_listing_is_vault_scoped_and_skips_legacy`.

## 12. Abuse-response ladder (ADR-010)

Escalate T0 → T1 → T2 → T3 → T4; T5 is incident-only, never routine.
Tiers marked MISSING are re-entry conditions, not runnable steps.

- T0 Observe (EXISTS): triage via §9 — byte/repair/429 metrics,
  voucher-spend hints, lease-listing kill-switch (§11) for that
  endpoint specifically.
- T1 Throttle one peer/holder (MISSING): no per-key limiter exists;
  today the only lever is the global HTTP limit
  (`CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN`, default 600) or voucher
  quotas (accept-until-quota, TTL-bounded, no revocation list).
- T2 Probation re-entry (MISSING): graduation is one-way; there is no
  demote path. Withhold-repair-with-liveness is the design gap.
- T3 Quarantine (EXISTS): `block_peer` / `unblock_peer`, §4. Verify
  drops in `ciphervault_swarm_repair_bytes_total`, not connection
  state alone.
- T4 Eject (EXISTS): remove from `CIPHERVAULT_TRUSTED_PEER_KEYS`,
  rotate the node key (§7), re-mesh (§2); old-key leases/vouchers
  untrusted until re-issued. See §9 compromised-node path.
- T5 Fleet-key rotation (MISSING procedure): new offline seed, re-pin
  every node (join fails closed when unset), old tickets die. No
  rotation drill has been run — practice before federating.

## 13. Scoped-secrets operations (T-903)

Account-service SLOs at SQLite scale (single instance, WAL, FULL
sync): value-read p99 <250ms debug / <50ms release (local evidence in
LOAD_SOAK_VALIDATION.md), zero `sqlite_busy_retries` under paced load,
audit export verify-first. systemd unit
`deploy/systemd/ciphervault-account.service` restarts on failure.

- Quotas (T-902): per-principal buckets — api 1000/60s, read-value
  300/60s, mint 30/60s, export 10/300s. 429 `QUOTA_EXCEEDED` carries
  `Retry-After` + `X-RateLimit-*`; 503 `QUOTA_UNAVAILABLE` means the
  store is down (fail-closed). Triage: a single principal 429ing is
  abuse or a runaway client; fleet-wide 429s are harness-sizing
  (raise the caller's pacing, not the buckets). Rows live in
  `abuse_quotas` (key `bucket:tenant:principal`).
- Dual-control export: bulk audit export needs a second credential:
  `curl -H "Authorization: Bearer $ADMIN" -H "x-step-up-authorization:
  Bearer $SECOND" $ACCT/v1/projects/$PID/audit/export > audit.jsonl`.
  Both principals need ViewAudit (admin/auditor), must differ, and the
  step-up token must be unbound. 403 `DUAL_CONTROL_REQUIRED` covers
  every step-up failure (no oracle). Ship the JSONL to append-only
  cold storage on a cron; the export self-verifies (`x-audit-head`).
  Paged: `?limit=` (default 10,000, max 50,000) bounds each response;
  follow `x-audit-next` cursors (`?after=<event_id>`) until the header
  disappears for the full chain. Each page verifies its own linkage.
- DPoP-lite: mint CI tokens bound to an ed25519 key
  (`bind_pubkey_ed25519_hex`); every use then needs a `DPoP` proof
  (single-use, ±60s). 401 `DPOP_REQUIRED` = proof missing;
  `DPOP_INVALID` = bad/expired/replayed. A stolen bound token alone
  buys nothing. CLI side (T-902 follow-up): set
  `CIPHERVAULT_DPOP_KEY=<64-hex-seed>` (or `@/path/to/seed.hex`)
  and every `project`/`secret`/`repo`/`run`/`migrate` CLI request —
  plus the dashboard proxy — attaches a fresh proof automatically.
  Env-only by design (never a flag: no shell-history leakage);
  unset = legacy behavior, set-but-bad = fail closed (requests
  abort; dashboard proxy answers 500 `DPOP_KEY_INVALID`).
- Backup/restore: live snapshot without downtime —
  `sqlite3 accounts.sqlite3 "VACUUM INTO '/backup/accounts.sqlite3'"`,
  then point a staging instance at the copy and check
  `GET /v1/projects/$PID/audit/export` returns 200 (chain verifies).
  RPO = snapshot age; RTO = copy + restart. Locked by
  `audit_chain::tests::backup_restore_roundtrip_preserves_chain`.
- Rotation storm: rotations are row-atomic with rollback-on-verify-fail;
  pace bulk rotations under the mint/api buckets and watch for 429s.
- Telemetry hygiene: audit rows, exports, and errors carry digests and
  metadata only — Trivy secret scanning gates the repo (security.yml)
  and the canary test proves values stay out of the audit surface.

## 14. Receipt suite during the 1.0.39 rollout

`CIPHERVAULT_RECEIPT_SUITE` selects how this operator signs leases,
proof-of-storage receipts and write vouchers:

- `legacy` (default in 1.0.39): bare Ed25519 hex, readable by every released
  client, including 1.0.38 and older.
- `hybrid`: `cvpq1:` Ed25519+ML-DSA-65 blobs. 1.0.39 clients verify both;
  clients at 1.0.38 and older reject `cvpq1:` as invalid hex, which drops
  this operator from quorum (`DEFAULT_REQUIRED_REPLICAS = 3`), so a single
  hybrid node breaks every old-client push.

`GET /v1/info` reports the active suite in `receipt_suite`. Unset or empty
means `legacy`; any other value stops startup with
`unsupported CIPHERVAULT_RECEIPT_SUITE`.

Order: upgrade every operator on `legacy` first, then clients, then flip the
operators to `hybrid` and restart them one at a time. Keep `legacy` as the
rollback: setting it back and restarting restores old-client pushes. Do not
flip to `hybrid` while any 1.0.38 client still pushes.

Confirmed locally on 2026-12-05 with a disposable three-operator 1.0.39
cluster (build 79450e9): a 1.0.38 client pushed 3/3 with the fleet on
`legacy` (exit 0) and 0/3 with the same operators on `hybrid` (exit 1,
quorum deficit); a 1.0.39 client pushed 3/3 in both modes.
