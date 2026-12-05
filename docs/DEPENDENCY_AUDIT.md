# Dependency audit policy

The 30 September 2026 remediation upgraded Ratatui to 0.30.2, which resolves
`lru` 0.18.5. This removes the vulnerable older LRU implementation from the
resolved workspace. Rust 1.89 is the workspace minimum; CI checks that toolchain.

The release also upgrades `rusqlite` from 0.32.1 to 0.40.2 and
`libsqlite3-sys` from 0.30.1 to 0.38.2. The bundled engine is now SQLite 3.53.2,
replacing 3.46.0. SQLite's upstream advisory identifies a rare corruption race
when separate WAL connections write/checkpoint concurrently; the fix first
shipped in 3.51.3, with backports to 3.44.6 and 3.50.7. The new bundled engine
includes that fix. [SQLite WAL-reset advisory](https://www.sqlite.org/wal.html#the_wal_reset_bug).

`fallible_uint` explicitly preserves checked `u64`/`usize` SQL conversions,
which newer Rusqlite versions make optional. Its default prepared-statement
cache remains enabled. Rusqlite 0.40.2 supports Rust 1.88, below the project's
unchanged Rust 1.89 minimum. This uses maintained upstream packages rather than
a local SQLite fork. [Rusqlite release](https://github.com/rusqlite/rusqlite/releases/tag/v0.40.2),
[feature definitions](https://github.com/rusqlite/rusqlite/blob/v0.40.2/Cargo.toml).

SQLite on-disk data is preserved; the upgrade does not replace application
databases or require exporting plaintext. Deployment still requires a verified
backup and an isolated rehearsal before swapping the production image.

CI rejects known vulnerabilities, unsound dependencies, and unmaintained
dependencies, with these two time-boxed maintenance exceptions:

| Advisory | Dependency | Reason | Review deadline |
|---|---|---|---|
| [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) | `paste` 1.0.15 | Linux `if-watch` 3.2.2 / `netlink-packet-core` 0.8.2 in libp2p still require this compile-time procedural macro. The advisory describes abandonment, with no patched release, rather than a reported exploitable vulnerability. | 31 December 2026 |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | `chrono` 0.4.45 | Unmaintained: the advisory covers all released versions and no patched release exists, so there is no safe upgrade. `chrono` is used across the workspace; the migration to jiff/time is tracked as a separate project. | 31 December 2026 |

This is an unresolved dependency-maintenance risk, not a claim that either
dependency is fixed. Each exception is limited to the advisory ID named above;
it does not suppress any other advisory, and it does not cover future
vulnerability advisories for the package. CI refuses to continue after the
deadline until the dependency is replaced or the exception is explicitly reviewed.
Do not force the newer incompatible netlink major version into the graph without
testing Linux network discovery and interface monitoring.

Reproduce the enforced audit:

```sh
cargo audit --deny unsound --deny unmaintained --ignore RUSTSEC-2024-0436 --ignore RUSTSEC-2026-0543
```

Run without the exception to see the outstanding maintenance warning:

```sh
cargo audit --deny unsound --deny unmaintained
cargo tree --target all -i paste
```

The last local audit used the RustSec database updated on 29 September 2026.
An audit is a point-in-time check; release CI must refresh the database.

## License policy and supply-chain gates (`deny.toml`)

`cargo deny` enforces the workspace license policy in CI
(`.github/workflows/security.yml`, `supply-chain-licenses` job):

```sh
cargo deny check licenses bans sources   # offline-capable
cargo deny check advisories               # needs network for the RustSec DB
```

- Allowed: MIT, Apache-2.0, ISC, BSD-2/3-Clause, Unlicense, Zlib, CC0-1.0,
  MIT-0, BSL-1.0, Unicode-3.0. Anything else (including strong copyleft)
  fails the build unless a per-crate exception with justification is added.
- Narrow exceptions (2026-11-07): `colored` and `attohttpc` (MPL-2.0, weak
  file-level copyleft, used unmodified) and `webpki-roots` (CDLA-Permissive-2.0
  root-store data). Revisit if any of them is forked or statically patched.
- `advisories` duplicates the `cargo audit` gate (including the RUSTSEC-2024-0436
  and RUSTSEC-2026-0543 exceptions above); `bans` keeps duplicate-version sprawl visible.
- `libp2p` stays pinned at 0.57 with the minimal feature set in the workspace
  root (`tcp, quic, dns, noise, yamux, identify, kad, gossipsub,
  request-response, cbor, mdns, ping, relay, dcutr, autonat, rendezvous,
  metrics, macros, ed25519`). Do not enable default features or add protocols
  without updating this doc and re-running both audit gates.
