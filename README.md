# 🛡️ CipherVault

<div align="center">

[![Version: v1.0.41](https://img.shields.io/badge/Version-v1.0.41-blue.svg)](dist/RELEASE_NOTES.md)
[![Rust: 1.89+](https://img.shields.io/badge/Rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)
[![Chunk Protocol: v2](https://img.shields.io/badge/Chunk%20Protocol-v2-brightgreen.svg)](crates/snapshot/CHUNK_PROTOCOL_V2.md)
[![Cryptography: XChaCha20-Poly1305](https://img.shields.io/badge/Cryptography-XChaCha20--Poly1305%20AEAD-purple.svg)](docs/CRYPTOGRAPHIC_AUDIT_SPECIFICATION.md)
[![Hardware: YubiKey PIV](https://img.shields.io/badge/Hardware%20Token-YubiKey%20PIV%20Native-teal.svg)](#-hardware-security-tokens-yubikey-piv)
[![Hermes Plugin: v0.8.1](https://img.shields.io/badge/Hermes%20Plugin-v0.8.1-8A2BE2.svg)](#-ai-agent-safety--the-hermes-plugin)
[![Verification](https://img.shields.io/badge/Verification-Quality%20Gates-blue.svg)](#-verification--quality-gates)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-red.svg)](SECURITY.md)
[![Contributing: DCO](https://img.shields.io/badge/Contributions-DCO%20Signed--off-blueviolet.svg)](CONTRIBUTING.md)

**Client-encrypted secret backup, version control, and clean-machine disaster recovery for confidential development files, with built-in guardrails for AI coding agents.**

Captures default to [Chunk protocol v2](crates/snapshot/CHUNK_PROTOCOL_V2.md) featuring content-defined chunk deduplication across edits, keyed identifiers (public candidate-file hashes no longer match v2 metadata), and domain-isolated HKDF-SHA256 derivations. Legacy chunk v1 remains supported for backward compatibility (or via CIPHERVAULT_CHUNK_V2_WRITE=0); both versions remain transparently readable. Read the [current security and operational guarantees](docs/CURRENT_SECURITY_GUARANTEES.md) before deploying.

**Current release: v1.0.41.** Use v1.0.29 or newer for Protocol v2 as the default writer, and v1.0.35 or newer for the full AI-agent guardrail set: exact-value output scrubbing, `--no-net` sandboxing, execution profiles and the tamper-evident agent audit log. The [Hermes plugin](#-ai-agent-safety--the-hermes-plugin) v0.8.9 pins v1.0.41. Upgrade every reader node before any v2 writer: older binaries cannot read newer v2 chunks. See [What's New](#-whats-new-since-v1029) and the [release notes](dist/RELEASE_NOTES.md).

*Git tracks your source code. CipherVault protects everything Git leaves behind.*

[The Problem It Solves](#-the-problem-ciphervault-solves) • [Architecture](#-system-architecture--trust-boundaries) • [Key Features](#-important-features) • [What's New](#-whats-new-since-v1029) • [Installation](#-installation-guide) • [Setup Guide](docs/SETUP_GUIDE.md) • [Quickstart Guide](#-quickstart-guide) • [Disaster Recovery](#-clean-machine-disaster-recovery) • [AI Agents & Hermes](#-ai-agent-safety--the-hermes-plugin) • [CLI Reference](#-complete-cli-command-reference) • [Docker Deployment](#-docker-compose--self-hosting) • [Project Status](#-project-status--known-limits) • [Docs Hub](docs/README.md) • [Contributing](CONTRIBUTING.md) • [Trademark](TRADEMARK.md)

</div>

---

## 🎯 The Problem CipherVault Solves

### The Developer's Dilemma
Modern software development requires dozens of confidential credentials: `.env` files, API keys, database connection strings, TLS certificates, service account tokens, and private signing keys. 

Developers are taught from day one: **never commit secrets to Git**. We dutifully add them to `.gitignore`. But once secrets are excluded from Git, developers face four critical vulnerabilities:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               THE SECRETS DILEMMA                                      │
├───────────────────────────────┬────────────────────────────────────────────────────────┤
│ The Vulnerability             │ The Real-World Risk & Impact                           │
├───────────────────────────────┼────────────────────────────────────────────────────────┤
│ 1. Accidental Git Leaks       │ One careless git commit or git push leaks credentials  │
│                               │ permanently into commit histories and public mirrors.  │
├───────────────────────────────┼────────────────────────────────────────────────────────┤
│ 2. The Clean-Machine          │ When a developer's laptop is lost, damaged, stolen,    │
│    Disaster Nightmare         │ or wiped, Git only restores source code. All unbacked  │
│                               │ local credentials, environment configs, and private   │
│                               │ keys are gone, causing days of manual resets.          │
├───────────────────────────────┼────────────────────────────────────────────────────────┤
│ 3. The Centralized SaaS Trap  │ Centralized cloud vaults (AWS Secrets Manager,         │
│                               │ 1Password, HashiCorp Vault) introduce custodial risks, │
│                               │ subscription costs, internet lock-in, and single       │
│                               │ points of failure for development workflows.           │
├───────────────────────────────┼────────────────────────────────────────────────────────┤
│ 4. Plaintext Disk Exposure &  │ Leaving .env files unencrypted on local disks exposes   │
│    Shoulder Surfing           │ secrets to malware, unauthorized terminal observers,  │
│                               │ and compromised dependency build scripts.              │
└───────────────────────────────┴────────────────────────────────────────────────────────┘
```

---

### How CipherVault Solves It (In Plain English)

Think of CipherVault as a **sovereign, decentralized safety deposit box and time machine for confidential files**:

1. **Client Encryption**: CipherVault encrypts tracked file content using `XChaCha20-Poly1305` before uploading it. Epoch keys leave the device only inside encrypted recovery envelopes.
2. **Content-Defined Chunks (FastCDC)**: Default v2 captures reuse the same encrypted object when padded chunk content is unchanged within a vault and epoch. Reuse depends on the edit and chunk boundaries; small files may fit in a single chunk. Legacy v1 captures (`CIPHERVAULT_CHUNK_V2_WRITE=0`) reuse only unchanged whole-file versions.
3. **Storage Operators**: Encrypted chunks are replicated across configured storage nodes. Paths and contents stay encrypted. Operators can observe public vault/epoch headers, chunk equality, object sizes, counts and access patterns; a node count alone does not establish independent failure domains.
4. **Clean-Machine Disaster Recovery**: An offline recovery kit or enough matching guardian shares can reconstruct a remotely replicated snapshot, provided its operators remain reachable and hold the complete recovery set. Signed device authority and ancestry are checked before selecting a recovery head.
5. **Environment Injection**: `ciphervault run` supplies decrypted values to the child process without creating a plaintext secrets file. The child, operating system, crash dumps and swap remain outside this file-writing guarantee.
6. **Agent-Safe by Design**: AI coding agents (through the [Hermes plugin](#-ai-agent-safety--the-hermes-plugin), the built-in `ciphervault mcp` server, or the `hook agent-pre`/`agent-post` guardrails) can scan, run, diff and back up secrets without secret values entering the model context. Output is exact-value scrubbed, the child's network can be sandboxed off, and every guarded action lands in a hash-chained, device-signed audit log you can verify afterwards.

---

## 🏛 System Architecture & Trust Boundaries

> **Diagram note:** the diagram below is the current architecture. The older SVGs in [`docs/diagrams/`](docs/README.md#-6-system-architecture-diagrams-docsdiagrams) predate the move to sovereign-only anchoring and still draw a removed Ethereum/Arbitrum L2 settlement lane.

```mermaid
flowchart TB
    subgraph Workstation ["Developer Workstation / CI/CD Runner"]
        direction TB
        Files["Local Confidential Files\n(.env, certs/server.key, config/credentials.json)"]
        FastCDC["FastCDC Slicing Engine\n(4 KiB min / 16 KiB avg / 64 KiB max)"]
        Crypto["Crypto Core Engine\n(XChaCha20-Poly1305 AEAD + versioned KDFs)"]
        Keyring[("OS Keyring & Local Store\nWindows DPAPI / Machine AEAD (vault.db)")]
        ZeroDisk["In-Memory Process Execution\n(ciphervault run -- npm start)"]
        
        Files --> FastCDC --> Crypto
        Crypto <--> Keyring
        Crypto --> ZeroDisk
    end

    subgraph Hardware ["Hardware Security Token"]
        YubiKey["YubiKey 5 Series PIV (PC/SC)\nSlot 9C: Ed25519 Touch Signing\nSlot 9D: X25519 Key Management"]
    end

    subgraph Operators ["Untrusted Storage Operator Federation"]
        direction TB
        OP1["Storage Node 1\n(cv-operator-1 :8201)"]
        OP2["Storage Node 2\n(cv-operator-2 :8202)"]
        OP3["Storage Node 3\n(cv-operator-3 :8203)"]
        P2P["P2P Mesh Swarm\n(libp2p / Kademlia DHT / DCUtR)"]
        
        OP1 <--> P2P
        OP2 <--> P2P
        OP3 <--> P2P
    end

    subgraph Maintenance ["Durability & Health Engine"]
        MaintDaemon["ciphervault-maintenance\n(PoS Challenge Audits & Autonomous Self-Repair)"]
    end

    subgraph Settlement ["Tamper-Evident Anchoring"]
        CipherChain["CipherChain (Sovereign PoA Ledger)\nciphervault-chain (Merkle State Accumulator)"]
    end

    subgraph Recovery ["Sovereign Clean-Machine Recovery"]
        PaperKit["Method A: Offline Paper Recovery Kit (Master Secret R)"]
        Shamir["Method B: M-of-N Shamir Threshold Guardians (GF(2^8))"]
        Approval["Method C: Out-of-Band Multi-Party Signoff"]
    end

    subgraph Agents ["AI Coding Agents"]
        AgentGuard["Hermes plugin / ciphervault mcp / hook agent-pre,post\n(leak guard, result scrubber, approval gate)"]
    end

    Crypto -.->|Capacitive Touch Presence| YubiKey
    AgentGuard ==>|"CLI calls: secret values never enter model context"| Crypto
    AgentGuard -.->|"Signed audit-log checkpoints"| Operators
    Crypto ==>|Encrypted Chunks & PoS Challenges| Operators
    MaintDaemon -.->|Durability Audits & Re-replication| Operators
    Crypto -.->|State Commitments| CipherChain
    Recovery ==>|Bit-for-Bit Clean Reconstruction| Workstation

    classDef client fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;
    classDef hsm fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#f8fafc;
    classDef ops fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#f8fafc;
    classDef maint fill:#701a75,stroke:#f472b6,stroke-width:2px,color:#f8fafc;
    classDef l2 fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#f8fafc;
    classDef rec fill:#4c1d95,stroke:#a78bfa,stroke-width:2px,color:#f8fafc;

    class Workstation,Files,FastCDC,Crypto,Keyring,ZeroDisk client;
    class Hardware,YubiKey hsm;
    class Operators,OP1,OP2,OP3,P2P ops;
    class Maintenance,MaintDaemon maint;
    class Settlement,CipherChain l2;
    class Recovery,PaperKit,Shamir,Approval rec;
    classDef agent fill:#831843,stroke:#f472b6,stroke-width:2px,color:#f8fafc;
    class Agents,AgentGuard agent;
```

### Core Security Invariants

* **Protected Local Keys**: Windows protects local device and epoch keys with DPAPI. Other platforms use an authenticated envelope backed by an explicitly configured master key or a private persistent key file. Missing key files are provisioned without overwriting existing or malformed files. Tracked working files, restore backups, paths and database metadata still require disk and account protection.
* **Zero-Plaintext to Storage Operators**: All chunk slicing, manifest generation, and encryption happen strictly on the client workstation. Storage operators receive opaque ciphertext blobs addressed by SHA-256 content identifiers (CIDs).
* **Zero-Disk Master Secret ($R$)**: The 256-bit root recovery secret $R$ is printed exclusively to your terminal upon initialization, requires interactive acknowledgement, and is immediately purged from RAM using memory-zeroizing fences (`ZeroizeOnDrop`).
* **Cryptographic Proof-of-Storage (PoS)**: Remote replica durability is verified using domain-separated nonce challenge-response protocols (`"CIPHERVAULT-POS-V1"`), slashing verification bandwidth by **99.96%** (461 bytes instead of 1 MiB per chunk).
* **Versioned Key Hierarchy**: Recovery descriptors and legacy manifest/file derivations retain the custom Blake2b v1 KDF. Random epoch and device keys are separate. New v2 opaque identifiers and chunk key/nonces use HKDF-SHA256 with explicit vault, epoch and domain bindings.

---

### Workspace Component Anatomy

CipherVault is a modular Rust workspace with operating system cryptography, SQLite and optional smartcard integrations:

| Component | Path | Language / Tech | Primary Responsibility |
|---|---|---|---|
| **CLI & Host** | `apps/cli` | Rust (Clap, Tokio, Axum) | Developer CLI (40+ commands), embedded dashboard server, and Ratatui TUI host. |
| **Agent Daemon** | `apps/agent` | Rust (Notify) | Autonomous background file watcher with debounced coherent snapshot capture. |
| **Web Dashboard** | `apps/ui` | HTML5, CSS3, Vanilla JS | Embedded visual secrets explorer, telemetry viewer, diff viewer, and Shamir simulator. |
| **Crypto Core** | `crates/crypto` | Rust (XChaCha20, Ed25519, Dalek) | AEAD primitives, custom Blake2b KDF, constant-time $\text{GF}(2^8)$ Shamir, sealed boxes, PC/SC PIV driver. |
| **Wire Format** | `crates/format` | Rust (Canonical CBOR) | Canonical deterministic serialization for Genesis, Head, Snapshot, and Manifest records. |
| **Snapshot Engine** | `crates/snapshot` | Rust (FastCDC, Gear Hash) | Versioned chunk encryption, reusable v2 objects, and journaled restore with rollback. |
| **Local Store** | `crates/local-store` | Rust (Rusqlite WAL, DPAPI) | Local SQLite state, tracked file registry, snapshot DAG, and device keyrings. |
| **Recovery Primitives** | `crates/recovery` | Rust (Shamir, CRC32) | Paper kit derivation, threshold guardian generation, and out-of-band challenge approval. |
| **Storage Client** | `crates/storage` | Rust (Reqwest, Futures) | Concurrent multi-operator replication pool, PoS verification, and sovereign anchor clients. |
| **Storage Operator** | `services/operator` | Rust (Axum, Tokio) | Zero-knowledge chunk store, PoS challenge responder, and P2P peer gossip. |
| **Maintenance Fleet** | `services/maintenance` | Rust (Tokio, Rusqlite) | Periodic replication auditor, node latency monitor, and autonomous self-repair scheduler. |
| **Account Service** | `services/account` | Rust (Axum, WebAuthn) | Optional self-hosted multi-device synchronization, passkey enrollment, and TOTP alternate login. |
| **Sovereign Ledger** | `crates/chain` | Rust (Ed25519, Sha2) | Zero-gas Proof-of-Authority anchoring ledger, Merkle state accumulator, and light-client verifier. Multi-validator consensus is not finished (see [Project Status](#-project-status--known-limits)). |
| **Redaction Engine** | `crates/redact` | Rust | Exact-value and credential-shape scrubbing (raw, base64/base64url, hex, percent- and JSON-escaped variants) behind `run --json`, `redact`, the agent bridge and audit paths. |
| **File Locking** | `crates/file-lock` | Rust (advapi32 FFI on Windows) | Locks secret files down to the current user (Unix `0600`; protected owner-only DACL on Windows) with no `icacls` shell-out. |
| **Hermes Plugin** | `plugins/ciphervault` | Python | Native [Hermes Agent](https://hermes-agent.nousresearch.com) plugin: 13 tools, leak-guard hooks, result scrubber, secret source and desktop pane. See [AI Agent Safety](#-ai-agent-safety--the-hermes-plugin). |
| **MCP Servers** | `ciphervault mcp` (in `apps/cli`), `services/mcp` | Rust / Python | Stdio Model Context Protocol server for Claude Code, Codex and Cursor (7 tools). Prefer the native `ciphervault mcp`; `services/mcp` is the older Python implementation. |
| **EVM Legacy (removed)** | *deleted in Phase 1* | Sovereign migration | Contracts/Foundry deleted; historical anchors in git tag `last-evm-anchor`. |

---

## ✨ Important Features

### 🔐 Cryptographic Sovereignty
* **Authenticated Client Encryption**: File payloads use `XChaCha20-Poly1305` (256-bit key, 192-bit nonce); header fields are authenticated and whole-file digest/order/length checks precede restore.
* **Opaque v2 Identifiers (Default Writer)**: Operators address encrypted CBOR objects by SHA-256 CID. Keyed v2 identifiers prevent public candidate-file hashing from matching v2 metadata; deterministic equality, object lengths, epoch/vault and access patterns remain visible. Snapshots written as legacy v1 (`CIPHERVAULT_CHUNK_V2_WRITE=0`) and snapshots made before v2 became the default keep their public candidate-confirmation limitation; v2 does not rewrite history. The v2 construction has not yet had external review (see [Project Status](#-project-status--known-limits)).
* **Memory Scrubbing**: Sensitive owned buffers use zeroization on release and error paths. This reduces retention; it does not prevent the OS or child processes from copying secrets.

### 🧩 Content-Defined Chunking (FastCDC)
* **Gear Rolling Hash**: Byte-level sliding window with compile-time `SplitMix64` lookup tables dynamically determines chunk boundaries (4 KiB min, 16 KiB avg, 64 KiB max).
* **Encrypted Chunk Reuse**: Unchanged v2 chunks retain their CIDs across edits and moves within the same vault and epoch, including repeated chunks in one file. Changing epochs or vaults deliberately changes their addresses. Historical v1 chunks bind the entire file version and do not provide this edit reuse.

### 📜 Clean-Machine Disaster Recovery
* **Emergency Offline Paper Recovery Kit**: Generates an interactive terminal recovery sheet containing Master Secret $R$ and a CRC32 checksum. Print or write this down once to restore your entire secret vault onto any new computer.
* **$M$-of-$N$ Shamir Threshold Guardians**: Split Master Secret $R$ across $N$ trusted teammates (e.g. 3-of-5). Any $M$ guardian shares can reconstruct the vault in memory using constant-time $\text{GF}(2^8)$ polynomial interpolation.
* **Out-of-Band Multi-Party Approvals**: Require cryptographic signatures from designated team leads before executing high-risk recoveries on clean or untrusted hardware (`ciphervault approve`).

### 🚀 Zero-Disk Process Execution (`ciphervault run`)
* **In-Memory Environment Injection**: Launch child processes (`npm start`, `cargo run`, `python app.py`, `docker compose up`) with decrypted secrets directly injected into their volatile process environment.
* **Zero Plaintext on Disk**: No plaintext `.env` files ever touch physical storage media.
* **Hermetic Isolation**: Strip existing host environment variables (`--no-inherit`) or inject runtime overrides (`--set PORT=8080`).
* **Least-Privilege Scoping**: Inject only the variables a command needs (`--allow-keys DATABASE_URL,REDIS_URL`) and cut off the child's network (`--no-net`: Linux `unshare`, macOS `sandbox-exec`, Windows AppContainer; refuses to run if the sandbox is unavailable).
* **Credential Proxy**: With `--proxy`, a loopback HTTP proxy in the parent process injects API keys into outbound requests so the real keys never enter the child's environment.
* **Execution Profiles**: Name reusable run policies in `.ciphervault/policy.toml` and apply them with `--profile` (see [Workspace policy](#workspace-policy-ciphervaultpolicytoml)).

### 🤖 AI Agent Safety
* **Hermes Plugin**: Twelve agent-safe tools, a `pre_tool_call` leak guard, a result scrubber and a Hermes secret source. Secret values never enter the model context ([details](#-ai-agent-safety--the-hermes-plugin)).
* **Native MCP Server**: `ciphervault mcp` serves status, scan, redact, run, push, diff and audit over stdio for Claude Code, Codex and Cursor.
* **Cross-Agent Guardrails**: `ciphervault hook agent-pre` / `agent-post` block secret-file reads, `export-env`, secret-bearing arguments and unguarded commits, and scrub tool results.
* **Redaction Filter**: `ciphervault redact` masks vault-exact values (raw, base64/base64url, hex, percent- and JSON-escaped) plus credential shapes from any text on stdin.
* **Tamper-Evident Audit Log**: `ciphervault agent-log` keeps a hash-chained, device-signed record of what agents touched, anchored to your operator fleet, so you can verify afterwards instead of trusting.
* **Zero-Knowledge Diagnostics**: `ciphervault env-doctor` compares code references and `.env.example` against vault keys and flags malformed values without printing any value.
* **Sealed Working Tree**: `ciphervault push --shred` (alias `--seal`) zero-fills and removes tracked plaintext from disk once the snapshot is sealed in the vault.

### 👁️ Shoulder-Surfing Safe Secret Diffing (`ciphervault diff`)
* **Masked by Default**: Inspect additions, deletions, and key modifications between snapshots or your working tree without exposing plaintext secret values on screen.
* **Private Reveal Mode**: Explicitly reveal unmasked values only when working in a secure environment with `--reveal`.
* **Auditable JSON Output**: Generate structured machine-readable reports for security pipelines and CI audits (`--json`).

### 🔑 Hardware Security Tokens (YubiKey PIV)
* **Native ISO 7816-4 APDU Driver**: Direct communication over platform PC/SC (`winscard.dll` on Windows, pcsc-lite on Linux/macOS) with zero external C dependencies.
* **Hardware-Bound Signing**: Private identity keys are locked in YubiKey PIV Slot 9C and never exported.
* **Capacitive Touch Presence**: Enforce physical finger touch on the security key before signing snapshot commits (`ciphervault push --touch`).

### 🖥️ Dual User Interfaces
* **Interactive Terminal UI (TUI)**: Fast, full-screen terminal interface powered by Ratatui and Crossterm with 8 views: Overview, Files, History, Operators, FastCDC chunk distribution, Hardware Token telemetry, Network Explorer, and Activity analytics (`ciphervault tui`). The Overview now shows the vault cryptographic suite and a live post-quantum posture panel; Operators shows each node's build, receipt suite, local/regional/offsite scope, server-side timing, and replication lag; Activity shows commit/push counts, a daily rhythm chart, and a local analytics report. Press `/` (or `Ctrl+F`) for global search and `:` (or `Ctrl+K`) for the command palette; `T`/`c` cycles four themes, and `?` opens the scrollable help guide.
* **Embedded Web Dashboard & Explorer**: Self-contained local web dashboard with zero tracking or external CDN dependencies for visually exploring chunk graphs, diffing secrets, and simulating Shamir ceremonies (`ciphervault ui`).

### ⏱️ Autonomous File Watcher Daemon (`ciphervault watch`)
* **OS-Level File Event Hook**: Listens to native filesystem change notifications using the `notify` crate.
* **Intelligent Debouncing & Coherent Reads**: Waits for writes to settle (default: 2 seconds) and verifies coherent reads before automatically creating FastCDC snapshots and replicating them to operators.
* **Missed-Event Recovery**: A three-second fallback scan compares tracked content with the committed manifest. Detection never acknowledges uncaptured bytes; failed captures remain dirty. Native events and queued capture jobs are bounded/coalesced, while a separate worker handles uploads and allows shutdown cancellation.
* **Historical Epochs and Restore**: Restore, diff and legacy run load each snapshot's recorded epoch key. Restores stage all verified files and backups in a private journal directory, then publish with per-file atomic replacement and rollback on failure. See the [transaction limits](docs/CURRENT_SECURITY_GUARANTEES.md#capture-restore-and-execution).

### 🚫 Git Leak Prevention Hook (`ciphervault hook`)
* **Automated `.gitignore` Sync**: Adding confidential files via `ciphervault track` automatically ensures they are excluded in `.gitignore`.
* **Pre-Commit Enforcement**: Installable Git pre-commit hook blocks accidental staging or committing of confidential files.

### ⛓️ Tamper-Evident Sovereign State Anchoring
* **Sovereign CipherChain Anchoring**: Anchor salted state commitments to CipherVault's own zero-gas Proof-of-Authority ledger. Blocks carry Ed25519 quorum signatures, and from block version 4 each signature also covers the signer's observed time. `ciphervault verify-anchor` checks the Merkle path, the quorum and the signed time locally, and fails if anything does not verify.
* **What an anchor proves today**: a solo anchor (this device is the only validator, the default) is tamper-evident against anyone without this device's key; it is not independent third-party evidence. Multi-validator fleet anchors do not commit yet, because operators do not cast votes. See [Project Status](#-project-status--known-limits) and the [CipherChain review](docs/audit/CIPHERCHAIN_REVIEW_2026-11-19.md).

---

## 🆕 What's New Since v1.0.29

Highlights of v1.0.30 through v1.0.35. The [release notes](dist/RELEASE_NOTES.md) have the full list and upgrade notes.

| Area | What changed |
|---|---|
| 🤖 **AI agents** | Native **Hermes plugin** (now v0.8.1, 13 tools), `ciphervault mcp`, `hook agent-pre`/`agent-post`, `redact`, `export-env`, and the tamper-evident `agent-log`. |
| 🔒 **Running secrets** | `run --allow-keys`, `--no-net` sandboxing (Linux, macOS, Windows), `--proxy` credential proxy, and `--profile` execution profiles from `.ciphervault/policy.toml`. |
| 🧹 **Sealing** | `push --shred` (`--seal`) removes plaintext from the working tree after sealing; `[vault] sealed_mode = true` makes it the default. |
| 🩺 **Diagnostics** | `env-doctor` zero-knowledge environment and schema checks; `status --json` reports sealed state. |
| ⛓️ **Sovereign chain** | Ethereum/Arbitrum anchoring removed. CipherChain only: validator rotation, recoverable anchor salts, and the multi-party `genesis propose/sign/assemble` ceremony. |
| 🛰️ **Operators** | Loopback-by-default API, 32-character minimum service tokens, signed Proof-of-Storage dedup receipts, guided `node setup`, and per-operator build-version drift visibility. |
| 🛟 **Recovery** | Threshold-aware Shamir recombination, SHA-256 kit checksums (old kits still load), passphrase-sealed key backups (`recovery key-backup` / `key-restore`). |
| 🖥️ **Platforms** | macOS Keychain, Linux Secret Service and PC/SC smartcard support on Linux/macOS are implemented but not yet exercised on real hosts ([status](#-project-status--known-limits)). |

---

## 📦 Installation Guide

### Prerequisites
* **Operating System**: Windows 10/11 (the verified path), macOS (Apple Silicon or Intel), or Linux (Ubuntu, Debian, Fedora, Arch). See [Project Status](#-project-status--known-limits) for what has been verified on which OS.
* **Rust Toolchain**: Rust `1.89.0` or newer (if building from source).
* **PC/SC Smartcard Service**: (Optional, only for YubiKey PIV hardware token features). Enabled by default on Windows (`winscard`); install `pcscd` on Linux.

---

### Option 1: Install Pre-Built Binary

#### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/samuel-1-avson/CipherVault/main/dist/scripts/install.ps1 | iex
```

#### macOS & Linux (Bash)
```bash
curl -fsSL https://raw.githubusercontent.com/samuel-1-avson/CipherVault/main/dist/scripts/install.sh | bash
```

> This repo is public, so the installers above work without a token.
> For a private fork, create a fine-grained personal access token with
> **Contents: read-only**, export it as `CIPHERVAULT_GITHUB_TOKEN`
> (`GH_TOKEN` / `GITHUB_TOKEN` also work), and pass it as an
> `Authorization: Bearer …` header on the bootstrap fetch — the
> installer reuses the variable for the release download, and
> `ciphervault update` reads the same variable.

---

### Option 2: Install via Cargo (Recommended for Rust Developers)

Install the CLI binaries (`ciphervault` plus its short alias `cv` — same tool, two names) directly from Git into your Cargo bin path:

```bash
cargo install --git https://github.com/samuel-1-avson/CipherVault.git ciphervault-cli
```

Ensure `~/.cargo/bin` (or `%USERPROFILE%\.cargo\bin` on Windows) is in your system's `PATH`.

---

### Option 3: Build From Source

Clone the repository and compile optimized release binaries for the entire workspace:

```bash
git clone https://github.com/samuel-1-avson/CipherVault.git
cd CipherVault

# Compile all workspace binaries with release optimizations
cargo build --workspace --release --locked
```

Compiled binaries will be available in `target/release/`:
* `ciphervault` — Main developer CLI, embedded web dashboard, and Ratatui TUI.
* `cv` — Short alias for the main CLI (same tool; use whichever name you prefer).
* `ciphervault-operator` — Zero-knowledge federated storage node service.
* `ciphervault-maintenance` — Autonomous replication auditor and self-repair daemon.
* `ciphervault-agent` — Background filesystem watcher daemon.
* `ciphervault-account` — Optional self-hosted account and device identity service.

---

### Short alias: `cv`

Every install ships two names for the same tool: `cv` and `ciphervault`.
`cv init`, `cv push`, `cv --help` all work, and `ciphervault` keeps working
everywhere it always has. (Installs from before the alias shipped only have
`ciphervault`; update, then rerun the installer once to pick up `cv`.)

---

### Shell Autocompletions

Generate native, high-performance autocompletions for your shell.
Each command name has its own script: `cv completions ...` completes `cv`, `ciphervault completions ...` completes `ciphervault`.

```bash
# PowerShell (add to your $PROFILE)
cv completions powershell | Out-String | Invoke-Expression

# Bash
eval "$(cv completions bash)"

# Zsh
eval "$(cv completions zsh)"

# Fish
cv completions fish > ~/.config/fish/completions/cv.fish
```

---

## ⚡ Quickstart Guide (canonical — 5 minutes)

One path, start to finish. Self-hosted fleets and the public operator
network are *Advanced* (below); you do not need a cluster for this.

### 1. Initialize a Vault in Any Project

```bash
cd ~/my-project
ciphervault init
```

> [!IMPORTANT]
> **RECORD YOUR EMERGENCY RECOVERY KIT!**
> CipherVault will display your **Offline Emergency Recovery Kit** (containing Master Secret $R$). Write it down and store it offline. $R$ is scrubbed from RAM immediately and never written unencrypted to disk. `init` probes your configured operators for reachability but never fails on it.

### 2. Track Confidential Files & Capture an Encrypted Snapshot

```bash
# Track confidential files (automatically adds them to .gitignore)
ciphervault track .env certs/server.key config/credentials.json

# Check vault status and tracked files
ciphervault status

# Slice (FastCDC), encrypt (XChaCha20-Poly1305), seal — locally for now
ciphervault push --local -m "Initial production environment"
```

### 3. Zero-Disk In-Memory Execution (`ciphervault run`)

See §4 below: `run` injects secrets into your command's environment in
RAM without writing plaintext to disk. On a fresh vault this is legacy
snapshot mode (`--legacy` acknowledges it); `ciphervault migrate plan`
adopts scoped secrets when you're ready.

### Advanced: replicate to a fleet

Replicated pushes (`ciphervault push` without `--local`) need operators
that have **enrolled this device** — a fresh vault's first remote push
fails with an enrollment/quorum message that tells you the next steps
(`push --local` now, `ciphervault doctor`, fleet enrollment via
`ciphervault invite --help`). Self-hosted:

```bash
# 3 local operators (loopback on the host), maintenance, dashboard
docker compose up -d
ciphervault init --operators http://127.0.0.1:8201 http://127.0.0.1:8202 http://127.0.0.1:8203 --import-gitignore
```

Every replicated push performs a per-object Proof-of-Storage challenge
readback, both as pre-upload dedup (objects with a valid *signed* proof
receipt are not re-uploaded) and as mandatory post-upload verification
before a replica counts toward quorum. Honest naming: this proves an
operator can produce the object on demand at challenge time — see
`docs/CURRENT_SECURITY_GUARANTEES.md` for exactly what it does not prove.

---

### 4. Zero-Disk In-Memory Execution (`ciphervault run`)

> **New projects start elsewhere:** bare snapshot-mode `run` (below) is legacy and prints a `LEGACY_PATH_DEPRECATED` warning. Run `ciphervault migrate plan` first to adopt scoped secrets, then `run` resolves from your project — or pass `--legacy` to keep the old behavior explicitly (examples below use the explicit form so they work on a fresh Quickstart vault).

Run your applications with secrets directly injected into their process environment in volatile RAM **without ever writing plaintext `.env` files to disk**:

```bash
# Node.js
ciphervault run --legacy -- npm start

# Python
ciphervault run --legacy -- python main.py

# Docker Compose
ciphervault run --legacy -- docker compose up

# Hermetic isolation (strip host environment variables)
ciphervault run --legacy --no-inherit -- python script.py

# Dry-run inspection (view decrypted variable keys without exposing values)
ciphervault run --legacy --dry-run -- node server.js

# Least privilege: inject only these variables and cut off the child's network
ciphervault run --legacy --allow-keys DATABASE_URL,REDIS_URL --no-net -- pytest -q

# Named execution profile from .ciphervault/policy.toml (see "Workspace policy" below)
ciphervault run --legacy --profile test -- pytest -q
```

---

### 5. Safe Secret Diffing (`ciphervault diff`)

Compare changes in your confidential files with automatic shoulder-surfing protection:

```bash
# View masked diff against active snapshot head (values hidden)
ciphervault diff

# Reveal plaintext values in a secure private terminal
ciphervault diff --reveal

# Diff between two historical snapshot revisions
ciphervault diff <snapshot_id_1> <snapshot_id_2>
```

---

### 6. Interactive Terminal User Interface (TUI)

Launch the full-screen terminal dashboard:

```bash
ciphervault tui
```

* **`[1] Overview`**: Active snapshot head, epoch age, tracked file count, storage quorum status, the vault's **Legacy / CV-PQ-1** suite, and a live **Post-Quantum Posture** panel with operator suite/build mix and warnings.
* **`[2] Files`**: Browse tracked confidential files, byte sizes, and modification timestamps.
* **`[3] History`**: Interactive snapshot DAG history with commit messages and CIDs.
* **`[4] Operators`**: Real-time roundtrip latency gauges, local/regional/offsite scope, server-side timing, per-operator replication receipts, healthy/degraded replica states, PoS status, and each operator's **binary version, build SHA, and receipt suite**.
* **`[5] FastCDC`**: Content-defined chunk distributions and deduplication efficiency graphs.
* **`[6] Token`**: Hardware token reader presence, PIV slot status, and touch policies.
* **`[7] Explorer`**: Public checkpoints, operator reachability, and object replica lookup. Press **`[/]`** to look up a CID or **`[b]`** to browse and search local CipherChain blocks.
* **Hotkeys**: Press `[p]` to commit and push a new snapshot; press `[a]` to anchor to CipherChain; press `[q]` to quit.
* **Endpoint scope**: The Operators tab labels endpoints as `LOCAL`, `REGIONAL`, or `OFFSITE`. Loopback/private endpoints are local; `CIPHERVAULT_OPERATOR_REGIONS` can name regions explicitly (`regional=…`, `local=…`), and sub-120 ms healthy paths are treated as regional. Reads prefer a local/private or explicitly local/regional copy first, then fall back to the full fleet; pushes still replicate to the configured quorum.

---

### 7. Embedded Web Dashboard & Secrets Explorer

Launch the local web dashboard for visual exploration:

```bash
ciphervault ui --port 8080
```

Open **`http://127.0.0.1:8080`** in your browser to inspect chunk graphs, review telemetry, and test recovery ceremonies. (A `--port` implies `--local`; bare `ciphervault ui` opens the public cloud explorer instead, and `--serve` runs the public read-only explorer server.)

Open **Network Explorer** for operator reachability, anchor receipts, and
object replica checks. The local dashboard also has **Local CipherChain**,
where you can filter by height, block hash, or commitment and verify inclusion.
Hermes Desktop offers both views on its **Open Network Explorer** page.

---

### 8. Autonomous File Watcher Daemon (`ciphervault watch`)

Run the background file watcher to automatically capture snapshots whenever you save a tracked secret:

```bash
# Watch with 2-second debounce and auto-sync replication
ciphervault watch --debounce 2 --sync
```

Whenever you modify and save `.env` in your code editor, CipherVault debounces for 2 seconds, verifies a coherent read, creates a FastCDC snapshot, and replicates the encrypted chunks to all operators automatically.

---

### 9. Hardware Security Token Signing (YubiKey PIV)

Bind snapshot commit signatures to a physical YubiKey 5 Series hardware token:

```bash
# Probe attached smartcard readers
ciphervault token probe

# Initialize vault binding device identity to physical token
ciphervault init --hardware-token

# Push snapshot requiring physical capacitive touch
ciphervault push -m "Hardware-verified commit" --touch
```

When `--touch` is enabled, host execution pauses until you physically touch the metal contact on your YubiKey. The private signing key never leaves the smartcard secure element.

---

### 10. Vault Health Check (`ciphervault doctor`)

Run an automated self-diagnostic check on your local vault configuration, OS keyring security, operator reachability, quorum consistency, and anchor freshness:

```bash
ciphervault doctor
```

The `recovery` check passes when the activity log holds either a passphrase key backup (`recovery key-backup`) or a kit drill that restored this vault (`recovery test --kit <file>` run inside the vault). A drill run elsewhere, or with another vault's kit, is not recorded. Re-run the drill after changing operators.

A replicated push (`push` without `--local`, all required operators verified) also clears queued uploads of older local-only snapshots that the new head supersedes, so the pending count reflects real upload debt. Snapshots on other branches stay queued.

---

## 🛡 Clean-Machine Disaster Recovery

Run `ciphervault status` or open the TUI Overview to see whether the active
snapshot has a confirmed remote backup and whether a completed drill matched
that exact snapshot. These indicators use local records of past checks. They
refer to the captured snapshot, so push any working-file changes you want backed up.

To verify your first remote backup, run `ciphervault push` with enrolled
operators, then run `ciphervault status` for the checkpoint and drill command.
Run the drill from the project directory and choose a new private destination
outside the project. The drill restores plaintext files and records the
result in the active vault. When you capture a newer snapshot, run a new drill
to verify it.

After a push reports `RemoteDurable`, save the printed **Recovery checkpoint**
with your offline recovery materials. It is the 64-character CID of the signed
snapshot record. Use the saved CID to require that exact backup on a replacement machine.

```bash
ciphervault recover --kit recovery-kit.txt --to ./restored --expect-record-cid <CID>
```

`ciphervault recovery test` accepts the same flag. A mismatch stops recovery
before it writes files or creates a vault in the destination. Save a new
checkpoint after each push you want to be able to verify. Recovery can verify
the checkpoint you saved even if an operator serves an older signed history.
With no checkpoint, the CLI reports that freshness is unverified.

If your workstation is lost, stolen, or destroyed, CipherVault enables complete secret restoration onto a clean replacement computer without access to any prior databases or cloud coordinators.

### Method A: Single Emergency Paper Recovery Kit

Restore all confidential files using your printed Master Secret $R$:

```bash
ciphervault recover --kit emergency_recovery_kit.txt --to ./restored_secrets/
```

CipherVault contacts the storage operators, downloads the encrypted chunks, reconstructs the key hierarchy in memory, decrypts each file, and restores them with bit-for-bit fidelity.

The kit records the operator endpoints that existed when it was printed. If the vault later moved to another fleet (for example from local test operators to the public fleet), name the current operators with `--via`; the kit's recovery key still authenticates every record, so the endpoint list only changes where to look:

```bash
ciphervault recover --kit emergency_recovery_kit.txt --to ./restored_secrets/ \
  --via https://op1.cipherv.online https://op2.cipherv.online https://op3.cipherv.online
```

The rebuilt vault's `operators.json` uses the fleet given with `--via`. `ciphervault recovery test` accepts the same flag, so a drill exercises the exact command a disaster would need.

---

### Method B: Threshold Guardian Reconstruction ($M$-of-$N$ Shamir)

For team environments, split the master recovery secret so that no single person can recover the vault alone:

```bash
# Generate 3 printable guardian sheets where any 2 are required to recover
ciphervault recovery split --threshold 2 --shares 3 --out-dir ./guardians
```

To recover on a clean machine, combine any $M$ guardian shares:

```bash
ciphervault recover --shares guardian_share_1_of_3.txt guardian_share_3_of_3.txt --to ./restored_secrets/
```

* **Constant-Time $\text{GF}(2^8)$ Arithmetic**: Polynomial Lagrange interpolation executes entirely in volatile memory with zero secret-dependent branches.
* **Zero Disk Exposure**: Secret $R$ is never written to disk during or after recovery.
* **100% Bit-for-Bit Identity**: All restored files are verified against original SHA-256 digests.

---

### Method C: Out-of-Band Multi-Party Gated Recovery

Enforce cryptographic approval receipts before restoring secrets onto untrusted hardware:

```bash
# Initiates a 600-second authorization challenge on the operator cluster
# (--approver-key pins whose receipts are accepted; without it recovery bails)
cv recover --kit emergency_recovery_kit.txt --to ./restored_secrets/ --require-approval --approver-key <TEAM_LEAD_PUBKEY_HEX>
```

An authorized team lead signs and approves the challenge from their enrolled device:

```bash
# Team lead inspects and approves the challenge
cv approve list
cv approve sign <CHALLENGE_ID>
```

---

## 🤖 AI Agent Safety & the Hermes Plugin

AI coding agents are useful and dangerous around secrets: they read `.env` files, echo values into logs, and `git add` things they should not. Once a secret enters a model's context it cannot be taken back. CipherVault's agent surfaces keep values on your machine, inside the CLI process, and let you **verify afterwards** what the agent touched.

### Pick an integration

| Integration | Best for | What you get |
|---|---|---|
| **[Hermes plugin](#the-hermes-plugin)** (`plugins/ciphervault`) | [Hermes Agent](https://hermes-agent.nousresearch.com) users | 13 tools, leak-guard and scrubbing hooks, a Hermes secret source, a desktop pane, and a setup wizard. The most complete integration. |
| **[`ciphervault mcp`](#claude-code-codex-and-cursor-mcp-and-hooks)** | Claude Code, Codex, Cursor | A stdio MCP server with 7 tools (status, scan, redact, run, push, diff, audit). |
| **[`hook agent-pre` / `agent-post`](#claude-code-codex-and-cursor-mcp-and-hooks)** | Any agent with tool-call hooks | Blocks secret reads and unsafe commits before they happen; scrubs results after. |

### The Hermes plugin

The plugin wraps the CipherVault CLI with agent-safe tools and hooks. It is version **0.8.1**, needs Hermes **0.23.0 or newer**, and lives in [`plugins/ciphervault/`](plugins/ciphervault/README.md).

```mermaid
flowchart LR
    Agent["Hermes agent / model"] -->|"tool call"| Pre["pre_tool_call\nleak guard + approval gate"]
    Pre -.->|"blocked: secret read, secret-dumping command,\nunsafe git add / commit / push"| Agent
    Pre -->|"allowed"| Tool["ciphervault_* tools\nor any other tool"]
    Tool --> CLI["ciphervault CLI\n(secret values stay inside this process)"]
    CLI --> Vault[("Encrypted vault\n+ hash-chained audit log")]
    Tool -->|"raw result"| Scrub["transform_tool_result\nexact-value + shape scrub"]
    Scrub -->|"scrubbed result only"| Agent
    Scrub -.->|"SHA-256 receipt of what the model saw"| Vault
```

#### Install

**Quickest path to try it:** `hermes ciphervault quickstart` runs the whole loop in a throwaway vault in about two minutes.

**Which version do you get?** `hermes plugins install ciphervault` installs the version pinned in the upstream Hermes plugin catalog. On 20 November 2026 that catalog entry was still **v0.6.5 (7 tools)**; the update to v0.8.0 is in review upstream ([NousResearch/hermes-agent#157417](https://github.com/NousResearch/hermes-agent/pull/157417)). To get **v0.8.1 (all 13 tools)** now, install from this repository:

```bash
# from a CipherVault checkout; use $HERMES_HOME instead of ~/.hermes if you set it
cp -r plugins/ciphervault ~/.hermes/plugins/ciphervault
hermes plugins enable ciphervault
hermes ciphervault bootstrap   # downloads the pinned, checksum-verified CLI (v1.0.41)
hermes ciphervault doctor      # confirms the CLI is compatible; exits nonzero if not
# restart Hermes: the ciphervault_* tools appear
```

```powershell
# Windows PowerShell equivalent of the copy step
Copy-Item -Recurse plugins\ciphervault "$HOME\.hermes\plugins\ciphervault"
```

`hermes ciphervault setup` is a guided wizard for the binary and `.ciphervault/policy.toml`. With `--wire-hermes` it also prints the `hermes config set` commands that point Hermes' own provider keys at the vault; it never edits Hermes' `config.yaml` itself.

> [!NOTE]
> **Platform status:** `bootstrap` pins a CLI binary for Windows x64, Linux x64 and macOS 13+ (Apple Silicon and Intel). Windows is the verified path. The Linux and macOS binaries are cross-built and have not yet been exercised on real hosts, so treat those platforms as unverified until [Project Status](#-project-status--known-limits) says otherwise. You can always build the CLI yourself (`cargo build --release -p ciphervault-cli`) and point `$CIPHERVAULT_BIN` at it.

#### The 13 tools

| Tool | What it does | What the model sees |
|---|---|---|
| `ciphervault_status` | Vault status: tracked file **paths**, sealed state, head, operator count, CLI version, workspace posture. Optional `history_limit` lists recent snapshot IDs; optional `watcher_health` reports watcher liveness, last capture, and the newest snapshot with a recorded remote verification. | Paths, counts, IDs and times |
| `ciphervault_scan` | Masked secret-sprawl scan of the workspace and staged diffs; `fix` appends findings to `.gitignore`. | Masked findings |
| `ciphervault_run` | Runs a command with secrets injected in RAM only. `--no-net` by default where supported, optional `--proxy`, optional `profile`. **Every call needs human approval.** | Scrubbed output |
| `ciphervault_push` | Encrypted snapshot of tracked secrets (local by default). `shred_working_copy=true` seals and removes plaintext; `local_only=false` replicates. | Result metadata |
| `ciphervault_recovery_drill` | Restores a kit or shares into a temp directory the tool creates, returns a SHA-256 manifest, then deletes it. | Hashes only |
| `ciphervault_redact` | Masks text with vault-exact and credential-shape redaction before you quote it. | Masked text |
| `ciphervault_audit` | Reads and verifies the agent audit log; `check_text` tells you whether a given output passed the scrubber. | Hashes and metadata |
| `ciphervault_env_doctor` | Finds missing and unused keys, `.env.example` drift and malformed values, even on sealed vaults; `sync_env_example` updates `.env.example`. | Key names and anomaly codes |
| `ciphervault_secret_generate` | Generates a random secret inside the vault (`base64url`, `hex`, `uuid`, `alphanumeric`) and seals it. | Name, format, length, short hash |
| `ciphervault_diff` | Masked key-level diff between snapshots or against the working tree (never `--reveal`). | Masked diff |
| `ciphervault_proxy_doctor` | Dry run: which vault keys map to built-in provider routes, policy upstreams, or nothing. | Key names |
| `ciphervault_secret_prompt` | Asks the **human** for a secret out of band (desktop drawer or hidden terminal prompt) so nobody pastes secrets into chat. | Nothing |
| `ciphervault_restore_preview` | Read-only preview of restoring one snapshot into the workspace: the CLI verifies it, then lists each file as create, replace or unchanged. The restore itself stays the user's command. | Paths, sizes, counts |

`history_limit`, `watcher_health` and `ciphervault_restore_preview` need CLI flags first shipped in v1.0.39; the pinned release is v1.0.41. An older CLI returns `cli_unsupported` for those options and everything else works as before.

A typical agent session follows this path: `env_doctor` → `scan` → fix sprawl → `secret_generate` or `secret_prompt` (if a key is missing) → `run` (dry run or profile first) → `diff` → `push` → `recovery_drill` after kit or share changes.

#### Hooks, middleware and extras

| Surface | What it does |
|---|---|
| `pre_tool_call` hook | **Leak guard.** Blocks reads and writes of secret files and the policy file, secret-dumping CLI commands, secret-shaped payloads sent to other tools, and `git add` / `commit` / `push` while sprawl violations exist. It also runs the approval gate for `ciphervault_run`. |
| `transform_tool_result` hook | Scrubs every other tool's result before it reaches the model, in 256 KB chunks with 4 KB seam overlaps up to 4 MB (`CIPHERVAULT_MAX_RESULT_CHARS`). Where a vault is present it fails closed: if the scrub or its audit receipt fails, the output is withheld. |
| `post_tool_call` hook | Records write and exec tool completions in the audit log. |
| `tool_request` middleware | Defaults the session working directory into `ciphervault_*` calls and attaches a one-time workspace posture summary. |
| Secret source `ciphervault` | Lets Hermes' own environment variables come from a vault at startup (see below). |
| `/ciphervault` and `hermes ciphervault …` | A chat slash command, and terminal commands `bootstrap`, `setup`, `status`, `doctor` and `quickstart`. |
| Desktop pane | Live vault status, a one-click **Seal & shred `.env`**, a masked **Secret Entry Drawer**, an **Env Health** card and a verified **Agent Audit** feed. |

To source Hermes' own environment from a vault, add this to your Hermes config:

```yaml
secrets:
  ciphervault:
    enabled: true
    vault_path: C:/path/to/project   # the folder that contains .ciphervault/
```

#### Workspace policy (`.ciphervault/policy.toml`)

A human-owned file that defines what agents may run. The CLI enforces it, and the leak guard blocks agent edits to it. Unknown keys are rejected, so typos fail loudly.

```toml
[vault]
sealed_mode = true        # every push also removes tracked plaintext from the working tree
default_no_net = true     # default to network-off child processes

[profiles.test]
commands = ["pytest", "cargo", "npm"]     # command allowlist for this profile
allow_keys = ["DATABASE_URL", "REDIS_URL"]  # inject only these variables
no_net = true

[profiles.llm_eval]
commands = ["python", "node"]
allow_keys = ["OPENAI_API_KEY"]
proxy = true              # real keys stay in the loopback proxy, outside the child
                          # (proxy and no_net cannot combine, so default_no_net is skipped here)

[profiles.llm_eval.upstreams]   # human-pinned proxy upstreams the agent cannot change
CUSTOM_GATEWAY_KEY = "https://gateway.example.com"
```

An agent then calls `ciphervault_run` with `profile="test"`, or you run `ciphervault run --profile test -- pytest -q` yourself. Approval prompts become scoped grants instead of a wall of flags.

#### What the plugin does, and what it does not

* **Approval is never bypassed.** Every `ciphervault_run` goes through Hermes' human-approval gate. An "always" grant covers only the same execution envelope: program, profile, inline-code hash, network mode and `allow_keys`. Approving an offline test run never covers inline code or wider access.
* **Provable, not just promised.** Every block, approval request, scrubbed result and agent write is appended to a hash-chained, device-signed audit log. Each scrubbed result records the SHA-256 of the exact output that reached the model. The chain head is anchored to your operator fleet on replicated pushes and when a run approval is requested. Verify with `ciphervault agent-log verify` and `ciphervault agent-log verify-remote`.
* **Network use.** The plugin downloads a pinned CLI during `bootstrap`, sends audit-head checkpoints to your configured operators, and reads the public dashboard when you open the Desktop Network Explorer. An explicit object lookup sends the entered CID. The local CipherChain view reads the local ledger.
* **Honest limits.** `ciphervault_run` still gives the approved child process the secrets it asked for: approve consciously, and prefer `allow_keys`, `--no-net` or `--proxy`. Scrubbing is exact-value plus credential-shape matching, not magic. The plugin has not had an external security audit, and the Linux and macOS paths are unverified (see above).

#### Requirements and validation

The plugin needs a CLI whose `redact --json` reports `exact_values_complete`. The pinned **v1.0.41** release does; v1.0.32 and earlier do not, and the plugin withholds vault-scoped output with them. Run `hermes ciphervault doctor` to check.

```bash
hermes plugins validate ./plugins/ciphervault --install-deps
hermes plugins doctor ciphervault
python3 -m pytest plugins/ciphervault/tests -q
```

More detail: [plugin README](plugins/ciphervault/README.md) (full disclosure), [agent skill rules](plugins/ciphervault/skills/ciphervault/SKILL.md), [demo script](plugins/ciphervault/DEMO.md), the [agent audit pattern](docs/audit/AGENT_AUDIT_PATTERN.md), and the [security review and roadmap](docs/SECURITY_AND_HERMES_PLUGIN_ROADMAP.md).

### Claude Code, Codex and Cursor (MCP and hooks)

Add the native MCP server to your agent's MCP configuration (for example `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "ciphervault": { "command": "ciphervault", "args": ["mcp"] }
  }
}
```

Its `ciphervault_run` tool defaults to `--no-net` on Linux, macOS and Windows, and it never forwards an agent-supplied `proxy_upstream`. To block secret reads and unsafe commits before they happen, wire the hooks into an agent that supports tool-call hooks. For Claude Code that looks like:

```json
{
  "hooks": {
    "PreToolUse":  [{ "matcher": "*", "hooks": [{ "type": "command", "command": "ciphervault hook agent-pre --json-decision" }] }],
    "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "ciphervault hook agent-post" }] }]
  }
}
```

`agent-pre` reads the tool call as JSON on stdin and denies by exiting with status 2 (or, with `--json-decision`, by returning a Claude Code `permissionDecision`). `agent-post` scrubs the tool result. The older Python server in `services/mcp` still works for existing configurations; new setups should use `ciphervault mcp`.

---

## 💻 Complete CLI Command Reference

| Command | Key Arguments & Flags | Description |
|---|---|---|
| `ciphervault init` | `[-f/--force] [-o/--operators <URL...>] [--save-kit <PATH>] [--hardware-token] [-i/--import-gitignore] [--reader <NAME>] [--pin <PIN>]` | Initializes a new vault, derives key hierarchy, prints paper recovery kit, and scans `.gitignore` for secrets. |
| `ciphervault track` | `[PATH...] [--from-gitignore] [--no-gitignore] [--allow-planned]` | Registers confidential files for snapshot tracking; automatically appends to `.gitignore` to prevent leaks. Missing paths are an error unless `--allow-planned`. |
| `ciphervault untrack` | `<PATH...>` | Stops tracking specified confidential files. |
| `ciphervault status` | `[--json] [--overview]` | Displays active vault metadata, tracked files, and active epoch. `--overview` adds snapshots, files, leases, anchors, and recent activity. `--json` also reports whether the working tree is sealed (`working_tree_sealed`). |
| `ciphervault push` | `[-m/--message <MSG>] [--touch] [--local] [--anchor] [--concurrency <N>] [--replicas <N>] [--shred/--seal] [--reader <NAME>] [--pin <PIN>]` | Slices files with FastCDC, encrypts, and replicates across operators with mandatory PoS readback verification; hardware touch optional. `--shred` (alias `--seal`) zero-fills and removes tracked plaintext from the working tree after sealing; `[vault] sealed_mode = true` in the workspace policy makes this the default. |
| `ciphervault pull` | `[-d/--dry-run] [-f/--force]` | Pulls and applies latest verified snapshots from storage operators. `--dry-run` checks without modifying local files. |
| `ciphervault history` | *None* | Displays the snapshot commit DAG history. |
| `ciphervault run` | `[-s/--snapshot <HEX>] [-e/--env-file <FILE>] [--project <SLUG>] [--env <ENV>] [--revision <64HEX>] [--endpoint <URL>] [--token <TOK>] [--legacy] [--no-inherit] [--dry-run] [-q/--quiet] [--json] [--set <K=V...>] [--allow-keys <K1,K2>] [--no-net \| --proxy [--proxy-upstream <VAR=https://host[@Header]>...]] [--profile <NAME>] -- <CMD...>` | Injects decrypted secrets directly into child process environment in volatile RAM (zero disk exposure). Scoped mode (`--project/--env`, optional `--revision`) fetches from the account service; `--legacy` keeps snapshot mode explicitly. `--json` exact-value scrubs captured output (for AI agents). `--allow-keys` injects only the named variables; `--no-net` sandboxes the child's network (Linux `unshare`, macOS `sandbox-exec`, Windows AppContainer; refuses to run if unsupported); `--proxy` keeps real API keys in a loopback credential proxy outside the child (conflicts with `--no-net`); `--profile` applies a profile from `.ciphervault/policy.toml`. |
| `ciphervault diff` | `[<SNAPSHOT_A>] [<SNAPSHOT_B>] [-f/--file <PATH>] [--reveal] [--json]` | Compares confidential file changes with shoulder-surfing masking enabled by default. |
| `ciphervault env-doctor` | `[--env-file <PATH>] [--sync-env-example] [--json]` | Zero-knowledge environment diagnostics: compares env references in code and `.env.example` against vault keys and flags malformed values (empty, whitespace-wrapped, unstripped quotes, placeholders, invalid URL/JSON, prefix mismatch) without printing any value. `--sync-env-example` safely updates `.env.example`. |
| `ciphervault redact` | `[--json] [--stdio]` | Filters stdin through vault-exact and credential-shape redaction; never prints a secret value. `--json` adds redaction counts and `exact_values_loaded`; `--stdio` runs a persistent JSON-lines bridge (redact + agent-log) for agent plugins. |
| `ciphervault export-env` | `[--env-file <FILE>] [--snapshot <HEX>] [--allow-working-copy] [--force-tty]` | **Prints decrypted values as JSON** for secret-manager integrations such as the Hermes secret source. Refuses to write to a terminal unless `--force-tty`. Never use it from an agent or in chat. |
| `ciphervault mcp` | *(none)* | Stdio Model Context Protocol server (7 tools: status, scan, redact, run, push, diff, audit) for Claude Code, Codex and Cursor. |
| `ciphervault agent-log` | `show [--limit <N>] [--json]` / `verify` / `check --output-sha256 <HEX>` / `anchor` / `verify-remote` / `export [--out <FILE>]` / `record …` | Tamper-evident, hash-chained, device-signed record of agent actions around the vault. `check` looks up the hash of an output that reached the model; `anchor`/`verify-remote` checkpoint and verify the chain head on the operator fleet. `record` is used by plugins and hooks. |
| `ciphervault restore` | `[-s/--snapshot <HEX>] [-t/--to <DIR>] [--dry-run] [--force] [--hardware-token] [--reader <NAME>] [--pin <PIN>]` | Verifies a historical snapshot, previews without writes or publishes a journaled merge restore. Restoring into the workspace refuses on dirty files unless `--force`. |
| `ciphervault recover` | `[-k/--kit <PATH>] [--shares <PATH...>] -t/--to <DIR> [--require-approval] [--approver-key <HEX...>] [--force]` | Reconstructs confidential files on a clean machine using a paper kit or $M$-of-$N$ threshold guardian shares. `--approver-key` (repeatable) pins whose receipts are accepted with `--require-approval`. |
| `ciphervault recovery split` | `-t/--threshold <M> -s/--shares <N> [--kit <PATH>] [-o/--out-dir <DIR>] [--stdout]` | Splits master recovery secret $R$ into printable Shamir paper guardian sheets. Requires `--out-dir` (or explicit `--stdout`); never retypes the secret by hand. |
| `ciphervault recovery show-descriptors` | *(alias: `export`)* | Displays public descriptors (signing PK, encryption PK, locator) without exposing secret $R$. This is NOT the secret kit — plus a lost-kit triage checklist. |
| `ciphervault recovery test` | `[-k/--kit <PATH>] -t/--to <DIR>` | Clean-restore drill into an isolated folder. |
| `ciphervault recovery key-backup` | `[-k/--kit <PATH>] [-s/--share <PATH...>] [--replicas <N>]` | Seals the kit (or threshold shares) with a passphrase and stores it on operators. |
| `ciphervault recovery key-restore` | `-l/--locator <64HEX> -o/--output <PATH> [--operator <URL...>]` | Fetches a passphrase-sealed kit backup (output must not exist). |
| `ciphervault prune` | `[--keep-last <N>] [--keep-days <D>] [--dry-run]` | Cleans up historical snapshots and performs chunk garbage collection per retention policy. |
| `ciphervault rekey` | `[--check] [--warn-days <D>]` | Rotates the vault epoch key and re-encrypts envelopes. |
| `ciphervault doctor` | `[--json]` | Runs comprehensive local diagnostics across vault state, OS keyring, operators, quorum, anchors, and recovery coverage. |
| `ciphervault tui` | `[--poll-ms <MS>]` | Launches interactive full-screen Terminal User Interface dashboard. |
| `ciphervault ui` | `[--host <ADDR>] [-p/--port <PORT>] [--no-browser] [--local] [--serve] [--url <URL>]` | Launches embedded Web Dashboard and Visual Secrets Explorer. `--local` serves the offline inspector; otherwise opens the production dashboard. |
| `ciphervault watch` | `[-d/--debounce <SECS>] [-s/--sync] [--dry-run]` | Listens to OS filesystem save events on tracked secrets; auto-snapshots and pushes on save. |
| `ciphervault anchor` | `[--head <CID>] [--daemon] [--interval <SECS>] [--rotate-to <KEYS>]` | Computes a salted state commitment and anchors to the CipherChain sovereign blockchain. `--rotate-to` (comma-separated member pubkeys) proposes a validator-set rotation taking effect next height. |
| `ciphervault verify-anchor` | `[--head <CID>]` | Verifies the state commitment, Merkle audit path, validator quorum and (block v4+) signed block time against the configured validator set, offline. Exits non-zero on any failure. |
| `ciphervault genesis` | `propose / sign / assemble` *(v1.0.30+; not in 1.0.28 binaries)* | Multi-party genesis ceremony: deterministic unsigned proposal, per-member device-key signatures, founder combines quorum into a chain dir. |
| `ciphervault publish-public-feed` | `-o/--output <PATH> [--network <LABEL>]` | Publishes a signed public checkpoint feed from local vault evidence for the public explorer. |
| `ciphervault audit` | `[-o/--operators <URL...>] [--export-inventory <PATH>] [--operator-pin <ENDPOINT=64HEX...>] [--recovery-drill]` | Audits ciphertext availability; the explicit drill fetches pinned remote objects and verifies plaintext in memory with historical local epoch keys. |
| `ciphervault repair` | `[-o/--operators <URL...>] [--replicas <N>]` | Detects degraded replicas and self-heals by streaming missing chunks from surviving operators. |
| `ciphervault peers` | `[-d/--discover] [--mesh]` | Queries operators to inspect active nodes, dynamically discover peers via P2P gossip, or mesh routing tables via announce. |
| `ciphervault lease create` | `<CLOSURE_64HEX> <BYTES> [--term-days <N>] [-o/--operator <URL>]` | Commits a storage lease for a closure digest on one operator (device session auth). |
| `ciphervault lease renew` | `<LEASE_ID> <DAYS> <BYTES> [-o/--operator <URL>]` | Renews an existing lease for additional days. |
| `ciphervault lease list` | `[--limit <N>] [-o/--operator <URL>]` | Lists this vault's leases on one operator (merges into the local receipt log). |
| `ciphervault voucher issue` | `<HOLDER_PK_64HEX> <QUOTA> [--ttl <SECS>] [-o/--operator <URL>]` | Issues a write voucher from an operator (needs `CIPHERVAULT_OPERATOR_SERVICE_TOKEN`). |
| `ciphervault invite` | `pubkey/issue/join/refresh/request/approve/combine/verify/requests/apply/decide` | Fleet-signed join tickets. Solo: `pubkey --fleet-key-file <SEED>`, `issue --fleet-key-file <SEED> <NODE_PK> [--keys-file <PATH>] [--ttl <S>] [--out <PATH>]`: `join --node <OWN_URL> <TICKET> [--via <URL...>]`, `refresh --node <OWN_URL> [--via <URL...>]`. Quorum: `request <NODE_PK> [--ttl <S>] [--out <PATH>]`, `approve --request <REQ> --fleet-key-file <SEED> [--out <PATH>]`, `combine --request <REQ> --approval <FILE...> [--out <PATH>]`, `verify --fleet-keys <K1,K2...> [--quorum-k <K>] <TICKET>`. Control-plane: `requests [--via <URL...>]`, `decide <REQ_ID> approved/rejected [--via <URL...>]`, `apply --node <OWN_URL> [--contact <STR>] [--via <URL...>]`. |
| `ciphervault node` | `setup [--name <N>] [--data-dir <DIR>] [--port <P>] [--yes] [--join-ticket <PATH>] [--no-start] [--p2p [--p2p-bootstrap <ADDR>...]]` + `start/stop/status/standing/p2p-info [--data-dir <DIR>]`, `backup --to <DIR> [--data-dir <DIR>]` | Run a storage node: guided first-run wizard, lifecycle, plain-language health and fleet-standing reports, identity backup, and P2P peering info. |
| `ciphervault approve` | `list` / `sign <CHALLENGE_ID> [-n/--name <ROLE>]` / `status <CHALLENGE_ID>` | Out-of-band cryptographic authorization for high-risk operations. |
| `ciphervault token` | `status/probe/list/slots [-r/--reader <NAME>]` + `pin [-p/--pin <PIN>] [--test] [--clear]` + `select [-r/--reader <NAME>]` | Inspects attached PC/SC smartcard readers, PIV slots, and touch policies; tests/caches or clears the cached PIN; persists the default reader. |
| `ciphervault hook install` | `[--force]` | Installs the Git pre-commit hook; refuses to clobber a foreign hook unless `--force` (backed up first). |
| `ciphervault hook check` | `[-d/--deep] [-f/--fix] [--json]` | Checks staged confidential files, secret sprawl, and unbacked modifications; `--fix` appends discoveries to `.gitignore`. |
| `ciphervault hook agent-pre` / `agent-post` | `agent-pre [--json-decision]` | Cross-agent PreToolUse / PostToolUse guardrails: block secret-file reads, `export-env`, secret-bearing arguments and unguarded git commits, and scrub tool results. |
| `ciphervault auth` | `init [--name <NAME>]` / `connect [--endpoint <URL>] [--label <STR>] [--vault-alias <STR>]` / `login` / `logout` / `status` | Manages the optional local account and device identity; `connect` registers with the hosted account service. |
| `ciphervault device` | `list` / `revoke <DEVICE_ID_32BHEX>` / `export-key <OUT>` (refuses to overwrite) / `import-keys <BUNDLE>` | Lists or revokes enrolled devices; exports/imports a passphrase-sealed device + epoch-key bundle. |
| `ciphervault vault` | `link [--alias <NAME>]` / `unlink` | Binds or removes the local vault from the account registry. |
| `ciphervault repo` | `bind --project <SLUG> --provider <github/gitlab/bitbucket/self-hosted> --repo-id <ID> --name <ORG/REPO> --url <URL> [--installation-id <ID>]` / `list --project <SLUG>` / `unbind --project <SLUG> [--binding <ID> or --provider <P> --repo-id <ID>] [--revoke] [--reason <STR>]` | Binds VCS repositories to a project by immutable provider id (suspend default, revoke terminal). |
| `ciphervault context` | `show` / `set [--project <SLUG>] [--env <ENV>]` / `clear` | Inspects and edits the local scope context file. |
| `ciphervault project` | `list` / `show <SLUG>` / `use <SLUG>` | Lists and resolves scoped-secret projects; `use` pins the context file (clears the environment). |
| `ciphervault secret` | `set <NAME> [--value <STR> or --value-stdin] [--type <T>] [--description <STR>] [--tag <T...>] [--repo-binding <ID>] [--service <ID>]` / `get <NAME> [--meta]` / `list [--tag <T...>] [--status <S>] [--limit <N>]` / `find <QUERY>` / `update [NAME] [--id <ID>] [--description <STR>] [--tag <T...>] [--status <S>] [--expires-at <RFC3339>]` / `delete [NAME] [--id <ID>] [--reason <STR>]` / `rotate [NAME] [--id <ID>] [--value <STR> or --value-stdin] [--reason <STR>] [--idempotency-key <KEY>]` (+ `--project/--env/--endpoint/--token` on each) | Manages scoped secrets (values rotate, never patch; `find` searches names only, never values). |
| `ciphervault migrate` | `plan [--vault <DIR>] --project <SLUG> [--default-env <ENV>] [--ack-production] [--dry-run] [--snapshot <HEX>]` / `apply --migration-id <ID>` / `verify --migration-id <ID>` / `resolve --migration-id <ID> --entry <ID> [--rename <NAME>] [--env <ENV>]` / `shred-legacy --confirm <SLUG>` | Migrates a legacy vault into scoped secrets (ledgered: plan, apply, verify, resolve, shred). |
| `ciphervault completions` | `<bash/elvish/fish/powershell/zsh>` | Emits native shell autocompletion for the name invoked (`cv` vs `ciphervault` have separate scripts). |
| `ciphervault update` | `[--check] [--reinstall]` | Checks for and installs the latest signed GitHub release. `--reinstall` repairs even when already current. |
| `ciphervault release` | `sign --tag <TAG> --sums <FILE> [--out <FILE>] [--key-file <FILE>]` / `verify --tag <TAG> --sums <FILE> --sig <FILE>` | Release engineering: signs and verifies `SHA256SUMS.txt` against the pinned trust roots. |

---

## 🐳 Docker Compose & Self-Hosting

CipherVault includes container configurations for a self-hosted storage federation. Strict operator enrollment and independently obtained identity pins must be configured; see [security and deployment guarantees](docs/CURRENT_SECURITY_GUARANTEES.md#operator-authentication-and-pins).

```bash
# Start 3-node storage federation, maintenance scheduler, and dashboard
docker compose up -d

# Check cluster status and health checks
docker compose ps

# Access embedded Web Dashboard
open http://localhost:8080
```

### Services Deployed

| Service | Container Name | Port | Description |
|---|---|---|---|
| `operator-1` | `ciphervault-operator-1` | `8201` | Primary zero-knowledge storage node |
| `operator-2` | `ciphervault-operator-2` | `8202` | Secondary zero-knowledge storage operator |
| `operator-3` | `ciphervault-operator-3` | `8203` | Tertiary zero-knowledge storage operator |
| `maintenance` | `ciphervault-maintenance` | Internal | Periodic replication auditor & SQLite `fleet.db` self-repair daemon |
| `account` | `ciphervault-account` | `8300` | Optional self-hosted account plane with WebAuthn passkeys & TOTP alternate login |
| `dashboard` | `ciphervault-dashboard` | `8080` | Self-contained visual explorer & dashboard |
| `public-feed-publisher` | `ciphervault-public-feed-publisher` | Internal | Optional (`--profile public-feed`): signs and refreshes the public checkpoint feed, keeping the signing key out of the public explorer process |

All published ports bind to `127.0.0.1` only. Put a reverse proxy in front of anything you expose beyond the host.

### Self-Hosted Multi-Server Deployment
For production deployments across independent servers or private clouds, deploy `ciphervault-operator` across 3+ distinct physical or virtual machines behind an HTTPS reverse proxy (such as Caddy or Nginx) with mutual TLS or bearer token authorization. Each operator requires only a persistent data directory and a single open port.

### Join the Fleet as an Operator
New operators start with the guided wizard (`ciphervault node setup` answers three questions, then starts the node), send their node public key to a fleet admin, and present the resulting ticket (`ciphervault invite join`) to enter probation — full trust after a day of uptime. Full ceremony: [operator playbook §10](docs/OPERATOR_PLAYBOOKS.md), [workflow guide Part 3](docs/WORKFLOW_GUIDE.md), and the [public testnet notes](docs/TESTNET.md).

---

## 📊 Performance Benchmarks

Historical x86_64 release measurements below describe the earlier implementation. They are workload examples, not v2 performance or universal deduplication guarantees; remeasure after protocol changes:

| Metric | Measured Value | Benchmark Description / Comparison |
|---|---|---|
| **Chunk+Encrypt Pipeline** | **362.21 MiB/s** | End-to-end FastCDC chunking + `XChaCha20-Poly1305` AEAD (`throughput_benchmark`) |
| **Decryption Throughput** | **669.74 MiB/s** | Streaming in-memory decrypt + reassembly, byte-identical round-trip |
| **FastCDC Boundary Reuse** | **96.15%** | Historical fixture preserved 25/26 plaintext chunks; v2 encrypted reuse is tested separately |
| **PoS Readback Wire Reduction** | **99.956%** | Reduced from 1,048,576 bytes to 461 bytes per 1 MiB chunk |
| **Concurrent Push Speedup** | **3.17x** | 8-way vs sequential replication, 48 x 16 KiB objects on 3 loopback operators (`push_bench`) |
| **Integrity Fidelity** | **100.00%** | Zero bitflips across all chaos failure and recovery drills |

---

## 🧪 Verification & Quality Gates

CipherVault enforces strict zero-warning compilation and comprehensive multi-layer testing across cryptography, networking, and UI:

```bash
# Execute the current workspace test suite (hosted CI is currently paused, so run the gates locally)
cargo test --workspace --locked

# Strict static analysis & linter enforcement (zero warnings policy)
cargo clippy --workspace --all-targets --locked -- -D warnings

# Formatting compliance check
cargo fmt --all -- --check

# Single-page UI headless regression suite
node apps/ui/audit.test.cjs

# Real Chrome/Edge CSP regression (browser required; override CIPHERVAULT_TEST_BROWSER)
node apps/ui/csp.browser.test.cjs

# Sovereign CipherChain regression suite
cargo test -p ciphervault-chain -p ciphervault-cli

# Hermes plugin tests (Python)
python3 -m pytest plugins/ciphervault/tests -q

# Confirm the README badge and UI version strings match Cargo.toml
node scripts/sync-version.cjs --check
```

---

## 📌 Project Status & Known Limits

CipherVault is a working, actively developed system. It is **not yet independently certified**, so read this table before you depend on it for production secrets.

| Area | Status |
|---|---|
| **External cryptographic audit** | Not yet performed. An engagement pack is in [`docs/audit/`](docs/audit/README.md). An independent *internal* reviewer pass (2026-11-10, against v1.0.32) found and fixed two HIGH findings. See [`SECURITY.md`](SECURITY.md). |
| **Chunk protocol v2** | The default writer since v1.0.29, but the construction is still awaiting external review. Legacy v1 remains readable and writable (`CIPHERVAULT_CHUNK_V2_WRITE=0`). |
| **Windows** | The verified platform. Release binaries and the Hermes plugin bootstrap are exercised here. |
| **Linux and macOS** | The v1.0.35 binaries are cross-built. Network sandboxing (`unshare`, `sandbox-exec`), macOS Keychain, Linux Secret Service and PC/SC smartcards on these systems are implemented but have not yet been run on real hosts, and hosted CI is currently paused. See [`docs/PLATFORM_SUPPORT.md`](docs/PLATFORM_SUPPORT.md). |
| **Hardware tokens** | Software-simulator regressions verify the YubiKey PIV flow. Physical-token behavior has not been established on every platform. |
| **Proof-of-Storage** | Proves an operator can produce an object at challenge time (a readback check), not storage over time. |
| **CipherChain anchoring** | Solo anchoring (this device as the only validator) works and verifies. Multi-validator fleet anchoring does not commit yet: operators admit and relay proposals but do not cast votes. The 2026-11-19 [CipherChain review](docs/audit/CIPHERCHAIN_REVIEW_2026-11-19.md) tracks this and the other open findings; block times are signed only from block version 4. |
| **Account plane** | Single-writer SQLite (LiteFS optional). The documented PostgreSQL topology is not implemented and fails closed. |
| **Releases** | v1.0.35 is a GitHub pre-release built locally, and its `SHA256SUMS.txt` is not signed (see the [audit pack](docs/audit/README.md)). The Hermes plugin compensates by verifying the CLI against SHA-256 pins in its own source. |

The authoritative lists are [`docs/CURRENT_SECURITY_GUARANTEES.md`](docs/CURRENT_SECURITY_GUARANTEES.md) (what is and is not guaranteed) and the [release notes](dist/RELEASE_NOTES.md).

---

## 📚 Further Documentation

Start with [**`CURRENT_SECURITY_GUARANTEES.md`**](docs/CURRENT_SECURITY_GUARANTEES.md), which states exactly what CipherVault does and does not guarantee. For deep technical specifications, audit reports, and deployment guides, explore the documentation hub in [`docs/`](docs/README.md):

* [**`SETUP_GUIDE.md`**](docs/SETUP_GUIDE.md) — Two-track setup for developers and node operators.
* [**`plugins/ciphervault/README.md`**](plugins/ciphervault/README.md) — Hermes plugin: full disclosure, binary resolution, MFA notes and validation.
* [**`PLATFORM_SUPPORT.md`**](docs/PLATFORM_SUPPORT.md) — What is verified on Windows, macOS and Linux (keyrings, smartcards, sandboxing).
* [**`SECURITY_AND_HERMES_PLUGIN_ROADMAP.md`**](docs/SECURITY_AND_HERMES_PLUGIN_ROADMAP.md) — Agent-security review of the CLI and plugin, with the status of each finding.
* [**`docs/audit/`**](docs/audit/README.md) — External-auditor engagement pack, threat model and the agent audit pattern.

* [**`WORKFLOW_GUIDE.md`**](docs/WORKFLOW_GUIDE.md) — Operator network overview, day-to-day user flow, and the run-a-node guide (Part 3).
* [**`OPERATOR_PLAYBOOKS.md`**](docs/OPERATOR_PLAYBOOKS.md) — Fleet operations: restart, mesh, vouchers, backup/restore, and the verified-join ceremony (§10).
* [**`TESTNET.md`**](docs/TESTNET.md) — Public testnet endpoints, join flow, and known issues.
* [**`SYSTEM_WORKFLOW.md`**](docs/SYSTEM_WORKFLOW.md) — Comprehensive architectural deep dive, cryptographic key hierarchy, and end-to-end sequence diagrams.
* [**`CRYPTOGRAPHIC_AUDIT_SPECIFICATION.md`**](docs/CRYPTOGRAPHIC_AUDIT_SPECIFICATION.md) — Mathematical specifications, constant-time $\text{GF}(2^8)$ arithmetic, and threat boundary models.
* [**`DEPLOYMENT_RUNBOOK.md`**](docs/DEPLOYMENT_RUNBOOK.md) — Production operations, multi-node deployment, reverse proxy hardening, and TLS configuration.
* [**`CICD_INTEGRATION.md`**](docs/CICD_INTEGRATION.md) — Zero-disk secret injection guides for GitHub Actions, GitLab CI, and CircleCI.
* [**`SECURITY_AUDIT_REPORT.md`**](dist/SECURITY_AUDIT_REPORT.md) — Security review findings and verification evidence.

---

## 🤝 Community, Governance & Contributing

CipherVault is an open-source, community-driven cryptographic project. We welcome developers, security researchers, cryptographers, and node operators to collaborate and contribute.

* **[Contributing Guidelines](CONTRIBUTING.md)** — Pull request workflow, local development setup, code quality gates, and commit signing conventions.
* **[Developer Certificate of Origin (DCO)](CONTRIBUTING.md#developer-certificate-of-origin-dco)** — How to sign off on commits (`git commit -s`) to certify code provenance and defend against intellectual property theft.
* **[Security Policy & Vulnerability Disclosure](SECURITY.md)** — Coordinated vulnerability reporting guidelines, Safe Harbor policy, and disclosure SLAs.
* **[Code of Conduct](CODE_OF_CONDUCT.md)** — Community standards and harassment-free pledge.
* **[Trademark & Brand Policy](TRADEMARK.md)** — Guidelines on using the CipherVault name and logo, rebranding requirements for forks, and protecting the project's identity.

---

## 📄 License & Trademark Notice

CipherVault is dual-licensed under either of:

* **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE) or [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0))
* **MIT License** ([`LICENSE-MIT`](LICENSE-MIT) or [http://opensource.org/licenses/MIT](http://opensource.org/licenses/MIT))

at your option.

> [!NOTE]
> **Trademark Notice:** Open source licenses grant rights to source code only. The name **CipherVault**, official logos, and project marks are protected brand assets. Any fork or modified distribution must be rebranded with an original name and distinct logo pursuant to our [Trademark Policy](TRADEMARK.md).
