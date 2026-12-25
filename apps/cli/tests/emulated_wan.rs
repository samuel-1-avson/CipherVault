// Copyright (c) 2026 Samuel Avornyoh and CipherVault Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Emulated-WAN acceptance harness (WP10): the real `ciphervault`
//! binary and real in-process operators behind per-operator delay
//! proxies on loopback, under a declared regional/offsite topology.
//! Every number from this file is **emulated**, never a WAN
//! measurement: plain HTTP (no TLS), no DNS, no loss, desktop hardware
//! and legacy security mode, as in the other replication fixtures.
//! See `docs/LOW_LATENCY_DECISION.md` section 4.5.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ciphervault_crypto::generate_signing_key;
use ciphervault_format::{
    compute_digest, from_canonical_cbor, to_canonical_cbor, GenesisRecord, HeadRecord,
    PROTOCOL_VERSION,
};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_operator::{create_router, OperatorState};
use ed25519_dalek::SigningKey;

#[path = "common/wan_proxy.rs"]
mod wan_proxy;

use wan_proxy::{ProxyMode, WanProxy};

/// Echo server for the proxy self-tests: accepts connections and
/// writes back whatever it reads, on std threads only.
fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buffer[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn echo_round_trip(stream: &mut TcpStream, payload: &[u8]) -> Duration {
    let started = Instant::now();
    stream.write_all(payload).unwrap();
    let mut reply = vec![0u8; payload.len()];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, payload);
    started.elapsed()
}

#[test]
fn wan_proxy_delays_each_direction_by_the_one_way_delay() {
    let echo = spawn_echo_server();
    let proxy = WanProxy::start(echo, Duration::from_millis(25)).unwrap();
    let mut stream = TcpStream::connect(proxy.addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // First round trip pays the emulated connection setup; the second
    // one is a bare request/response over the delayed link.
    let first = echo_round_trip(&mut stream, b"ping");
    let second = echo_round_trip(&mut stream, b"ping");
    assert!(
        second >= Duration::from_millis(50),
        "25 ms each way must take at least 50 ms, took {second:?}"
    );
    assert!(
        second < Duration::from_millis(50 + 250),
        "delay overshot badly: {second:?}"
    );
    // A fresh connection costs about one extra RTT over a warm one.
    assert!(
        first >= second + Duration::from_millis(30),
        "connection setup should add about one RTT: first {first:?}, warm {second:?}"
    );
    assert_eq!(proxy.connections_accepted(), 1);
    // Counters increment just after each write; wait for them to settle
    // instead of racing the pump threads.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !(proxy.bytes_up() >= 8 && proxy.bytes_down() >= 8) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(proxy.bytes_up() >= 8 && proxy.bytes_down() >= 8);
}

#[test]
fn wan_proxy_never_reorders_bytes_under_burst() {
    let echo = spawn_echo_server();
    let proxy = WanProxy::start(echo, Duration::from_millis(5)).unwrap();
    proxy.set_delay(Duration::from_millis(5), Duration::from_millis(20));
    let mut stream = TcpStream::connect(proxy.addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut expected = Vec::new();
    for i in 0..100u32 {
        let chunk = format!("{i:04}").into_bytes();
        expected.extend_from_slice(&chunk);
        stream.write_all(&chunk).unwrap();
    }
    let mut received = vec![0u8; expected.len()];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(received, expected, "FIFO order must hold under jitter");
}

#[test]
fn wan_proxy_blackhole_stalls_and_refuse_closes() {
    let echo = spawn_echo_server();
    let proxy = WanProxy::start(echo, Duration::from_millis(1)).unwrap();

    // Blackhole: the connection is accepted and held, nothing returns.
    proxy.set_mode(ProxyMode::Blackhole);
    let mut stalled = TcpStream::connect(proxy.addr()).unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    stalled.write_all(b"ping").unwrap();
    let mut byte = [0u8; 1];
    let outcome = stalled.read(&mut byte);
    assert!(
        matches!(outcome, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
            || e.kind() == std::io::ErrorKind::TimedOut),
        "blackhole must stall, got {outcome:?}"
    );
    drop(stalled);

    // Reopening serves traffic again, then Refuse closes the existing
    // connection and refuses new ones.
    proxy.set_mode(ProxyMode::Open);
    let mut live = TcpStream::connect(proxy.addr()).unwrap();
    live.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    echo_round_trip(&mut live, b"ping");
    proxy.set_mode(ProxyMode::Refuse);
    let closed = live.read(&mut byte);
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "refuse must close existing connections, got {closed:?}"
    );
    let mut refused = TcpStream::connect(proxy.addr()).unwrap();
    refused
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _ = refused.write_all(b"ping");
    let refused_read = refused.read(&mut byte);
    assert!(
        matches!(refused_read, Ok(0) | Err(_)),
        "refuse must not answer new connections, got {refused_read:?}"
    );
}

// ---------------------------------------------------------------------------
// Fleet fixture: real operators behind proxies, declared topology, real
// operator pins. Every endpoint is a 127.0.0.1 proxy address; tests assert
// that before configuring anything.
// ---------------------------------------------------------------------------

const METRO_A: usize = 0;
const METRO_B: usize = 1;
const CENTRAL_A: usize = 2;
const CENTRAL_B: usize = 3;
const EAST: usize = 4;
const LOCAL: usize = 5;

struct OpNode {
    state: Arc<OperatorState>,
    handle: tokio::task::JoinHandle<()>,
    proxy: WanProxy,
    dir: PathBuf,
    key: SigningKey,
}

/// Spawns one operator on a fresh listener over `dir`/`key` and points
/// `proxy` at it when one is given (restart keeps the proxy address).
async fn spawn_on(
    name: &str,
    dir: PathBuf,
    key: SigningKey,
) -> (
    Arc<OperatorState>,
    tokio::task::JoinHandle<()>,
    std::net::SocketAddr,
) {
    fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(OperatorState::new_with_security(
        name.into(),
        dir,
        key,
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router_state = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, create_router(router_state))
            .await
            .unwrap();
    });
    (state, handle, addr)
}

struct Fleet {
    base: PathBuf,
    nodes: Vec<OpNode>,
}

impl Fleet {
    /// Five operators (metro-a, metro-b, us-central1 x2, us-east1), plus
    /// a same-host `local=` operator when `include_local`.
    async fn new(
        tag: &str,
        regional_one_way: Duration,
        offsite_one_way: Duration,
        include_local: bool,
    ) -> Self {
        let base =
            std::env::temp_dir().join(format!("cv-wan-{tag}-{:032x}", rand::random::<u128>()));
        fs::create_dir_all(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let mut plan: Vec<(&str, Duration)> = vec![
            ("metro-a", regional_one_way),
            ("metro-b", regional_one_way),
            ("central-a", offsite_one_way),
            ("central-b", offsite_one_way),
            ("east", offsite_one_way),
        ];
        if include_local {
            plan.push(("local", Duration::ZERO));
        }
        let mut nodes = Vec::new();
        for (index, (name, delay)) in plan.into_iter().enumerate() {
            let key = generate_signing_key();
            let dir = base.join(format!("op{index}-{name}"));
            let (state, handle, addr) = spawn_on(name, dir.clone(), key.clone()).await;
            let proxy = WanProxy::start(addr, delay).unwrap();
            nodes.push(OpNode {
                state,
                handle,
                proxy,
                dir,
                key,
            });
        }
        let fleet = Self { base, nodes };
        for endpoint in fleet.endpoints() {
            assert!(
                endpoint.starts_with("http://127.0.0.1:"),
                "topology endpoints must stay on loopback: {endpoint}"
            );
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        fleet
    }

    fn endpoints(&self) -> Vec<String> {
        self.nodes
            .iter()
            .map(|node| node.proxy.endpoint())
            .collect()
    }

    fn endpoint(&self, index: usize) -> String {
        self.nodes[index].proxy.endpoint()
    }

    /// `CIPHERVAULT_OPERATOR_REGIONS` for this fleet. The two centrals
    /// share one failure domain. Tier words are explicit because every
    /// endpoint here is 127.0.0.1, whose address tier would otherwise
    /// be (correctly, for a real fleet) same-host `local`.
    fn regions(&self) -> String {
        let mut regions = format!(
            "regional@metro-a={};regional@metro-b={};offsite@us-central1={},{};offsite@us-east1={}",
            self.endpoint(METRO_A),
            self.endpoint(METRO_B),
            self.endpoint(CENTRAL_A),
            self.endpoint(CENTRAL_B),
            self.endpoint(EAST),
        );
        if self.nodes.len() > LOCAL {
            regions.push_str(&format!(";local={}", self.endpoint(LOCAL)));
        }
        regions
    }

    /// Real identity pins (production mechanism), by proxy endpoint.
    fn pins(&self) -> String {
        self.nodes
            .iter()
            .map(|node| {
                format!(
                    "{}={}",
                    node.proxy.endpoint(),
                    hex::encode(node.key.verifying_key().as_bytes())
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn set_offsite_mode(&self, mode: ProxyMode) {
        for &index in &[CENTRAL_A, CENTRAL_B, EAST] {
            self.nodes[index].proxy.set_mode(mode);
        }
    }

    fn offsite_endpoints(&self) -> Vec<String> {
        [CENTRAL_A, CENTRAL_B, EAST]
            .iter()
            .map(|&index| self.endpoint(index))
            .collect()
    }

    fn cli(&self, root: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ciphervault"));
        command
            .args(args)
            .current_dir(root)
            .env("CIPHERVAULT_ACCOUNT_DIR", root.join("isolated-account"))
            .env(
                "CIPHERVAULT_KEYSTORE_PATH",
                root.join("isolated-master.key"),
            )
            .env("CIPHERVAULT_MASTER_KEY", "66".repeat(32))
            .env("CIPHERVAULT_OPERATOR_REGIONS", self.regions())
            .env("CIPHERVAULT_OPERATOR_PINS", self.pins())
            .env("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN", "0")
            .env("CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN", "0")
            .env_remove("CIPHERVAULT_OPERATORS")
            .env_remove("CIPHERVAULT_SCOPE_TOKEN")
            .env_remove("CIPHERVAULT_ACCOUNT_ENDPOINT")
            .env_remove("CIPHERVAULT_OPERATOR_SERVICE_TOKEN")
            .env_remove("CIPHERVAULT_DASHBOARD_URL")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    fn run_ok(&self, root: &Path, args: &[&str]) -> String {
        let output = self.cli(root, args).output().unwrap();
        assert!(
            output.status.success(),
            "CLI {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn run(&self, root: &Path, args: &[&str]) -> Output {
        self.cli(root, args).output().unwrap()
    }

    /// init + track, with `.env` holding `content`. No push yet.
    fn init_vault(&self, root: &Path, content: &str) {
        fs::create_dir_all(root).unwrap();
        let mut args: Vec<&str> = vec!["init", "--operators"];
        let endpoints = self.endpoints();
        args.extend(endpoints.iter().map(String::as_str));
        self.run_ok(root, &args);
        fs::write(root.join(".env"), content).unwrap();
        self.run_ok(root, &["track", ".env"]);
    }

    async fn restart(&mut self, index: usize) {
        self.nodes[index].handle.abort();
        let dir = self.nodes[index].dir.clone();
        let key = self.nodes[index].key.clone();
        let (state, handle, addr) = spawn_on(&format!("restarted-{index}"), dir, key).await;
        self.nodes[index].proxy.set_upstream(addr);
        self.nodes[index].state = state;
        self.nodes[index].handle = handle;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

impl Drop for Fleet {
    fn drop(&mut self) {
        for node in &self.nodes {
            node.handle.abort();
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn open_store(root: &Path) -> LocalVaultStore {
    LocalVaultStore::open(root.join(".ciphervault").join("vault.db")).unwrap()
}

fn outbox_endpoints(root: &Path) -> Vec<String> {
    let mut endpoints: Vec<String> = open_store(root)
        .list_offsite_outbox()
        .unwrap()
        .into_iter()
        .map(|row| row.endpoint)
        .collect();
    endpoints.sort();
    endpoints.dedup();
    endpoints
}

fn locator_hex(root: &Path) -> String {
    let (_, _, locator) = open_store(root).get_recovery_descriptor_blobs().unwrap();
    hex::encode(locator)
}

fn active_head_hex(fleet: &Fleet, root: &Path) -> String {
    let out = fleet.run_ok(root, &["status", "--json", "--watcher"]);
    let status: serde_json::Value = serde_json::from_str(&out).unwrap();
    status["active_head_hex"].as_str().unwrap().to_string()
}

fn count_heads(node: &OpNode, locator: &str, snapshot_hex: &str) -> usize {
    node.state
        .get_recovery_records(locator)
        .iter()
        .filter_map(|record| from_canonical_cbor::<HeadRecord>(record).ok())
        .filter(|head| hex::encode(&head.snapshot_id) == snapshot_hex)
        .count()
}

fn holds_head(node: &OpNode, locator: &str, snapshot_hex: &str) -> bool {
    count_heads(node, locator, snapshot_hex) > 0
}

/// Points the process-global keystore settings at this vault's test
/// keystore, the same env `Fleet::cli` gives CLI subprocesses. The
/// in-process watcher reads them from the environment; without this it
/// silently depends on whatever keystore the host machine happens to
/// have (which a clean Linux container does not).
fn use_vault_keystore(root: &Path) {
    std::env::set_var("CIPHERVAULT_ACCOUNT_DIR", root.join("isolated-account"));
    std::env::set_var(
        "CIPHERVAULT_KEYSTORE_PATH",
        root.join("isolated-master.key"),
    );
    std::env::set_var("CIPHERVAULT_MASTER_KEY", "66".repeat(32));
}

async fn drain(root: &Path, fleet: &Fleet) {
    use_vault_keystore(root);
    let watcher = ciphervault_agent::VaultWatcher::new(ciphervault_agent::WatcherConfig {
        root_dir: root.to_path_buf(),
        debounce: Duration::from_secs(1),
        replicate_remote: true,
        operators: fleet.endpoints(),
        dry_run: false,
    })
    .unwrap();
    watcher.drain_offsite_outbox().await.unwrap();
}

fn copy_vault(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in walkdir::WalkDir::new(from.join(".ciphervault")) {
        let entry = entry.unwrap();
        let rel = entry
            .path()
            .strip_prefix(from.join(".ciphervault"))
            .unwrap();
        let target = to.join(".ciphervault").join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target).unwrap();
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

const REGIONAL_ONE_WAY: Duration = Duration::from_millis(2);
const OFFSITE_ONE_WAY: Duration = Duration::from_millis(20);
const CONTENT_V1: &str = "SYNTHETIC_WAN=first\n";
const CONTENT_V2: &str = "SYNTHETIC_WAN=second\n";

/// (a) Quorum ack: durable at the two regional domains, offsite queued
/// and not yet holding the head; a drain then converges every operator,
/// verified by discovery on a second workstation (pull).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_ack_queues_offsite_until_drained() {
    let fleet = Fleet::new("ack", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, false).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    // Blackhole offsite for the quorum push so "not yet holding the
    // head" is a property of the setup, not a timing race between a
    // fast offsite pipeline and a stalled regional one.
    fleet.set_offsite_mode(ProxyMode::Blackhole);
    let out = fleet.run_ok(
        &root,
        &["push", "-m", "quorum", "--ack", "quorum", "--replicas", "2"],
    );
    assert!(out.contains("RemoteDurable"), "push output: {out}");
    assert!(
        out.contains("(2/2 independent replicas"),
        "quorum must report 2/2 domains: {out}"
    );
    assert!(
        out.contains("queued in the offsite outbox"),
        "offsite must be reported queued, not durable: {out}"
    );

    let head = active_head_hex(&fleet, &root);
    let locator = locator_hex(&root);
    // The regional pair holds the head; no offsite operator does yet,
    // and exactly the offsite endpoints are queued.
    assert!(holds_head(&fleet.nodes[METRO_A], &locator, &head));
    assert!(holds_head(&fleet.nodes[METRO_B], &locator, &head));
    for &index in &[CENTRAL_A, CENTRAL_B, EAST] {
        assert!(
            !holds_head(&fleet.nodes[index], &locator, &head),
            "offsite operator {index} must not hold the head before drain"
        );
    }
    let mut expected = fleet.offsite_endpoints();
    expected.sort();
    assert_eq!(outbox_endpoints(&root), expected);

    fleet.set_offsite_mode(ProxyMode::Open);
    drain(&root, &fleet).await;
    assert!(
        outbox_endpoints(&root).is_empty(),
        "drain empties the outbox"
    );
    for (index, node) in fleet.nodes.iter().enumerate() {
        assert!(
            holds_head(node, &locator, &head),
            "operator {index} must hold the head after drain"
        );
        let leases = fs::read_dir(node.dir.join("leases"))
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert!(leases > 0, "operator {index} must hold a lease after drain");
    }

    // Discovery-based verification: a cloned workstation at the same
    // state pulls with nothing to do (the head is discoverable whole).
    let ws2 = fleet.base.join("ws2");
    copy_vault(&root, &ws2);
    fs::write(ws2.join(".env"), CONTENT_V1).unwrap();
    let pull = fleet.run_ok(&ws2, &["pull"]);
    assert!(
        pull.contains("Already up to date"),
        "cloned workstation must discover the head as current: {pull}"
    );
}

/// (b) Crash after ack: the CLI is killed as soon as the durable line
/// appears; the outbox rows it wrote survive the kill, the snapshot is
/// pullable from the regional pair alone, and offsite later converges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_after_ack_keeps_outbox_and_regional_restore() {
    let fleet = Fleet::new("crash", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, false).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    fleet.run_ok(&root, &["push", "-m", "base", "--ack", "all"]);

    // A second workstation frozen at the baseline snapshot.
    let ws2 = fleet.base.join("ws2");
    copy_vault(&root, &ws2);
    fs::write(ws2.join(".env"), CONTENT_V1).unwrap();

    fs::write(root.join(".env"), CONTENT_V2).unwrap();
    // Same determinism as the quorum-ack test: offsite cannot receive
    // anything before the kill, whatever the timing races do.
    fleet.set_offsite_mode(ProxyMode::Blackhole);
    let mut child: Child = fleet
        .cli(
            &root,
            &[
                "push",
                "-m",
                "crashed",
                "--ack",
                "quorum",
                "--replicas",
                "2",
            ],
        )
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut saw_durable = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(line) if line.contains("RemoteDurable") => {
                saw_durable = true;
                break;
            }
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        saw_durable,
        "push must print its durable line before the kill"
    );
    let _ = child.kill();
    let _ = child.wait();

    // The ack was already durable and its outbox rows persisted.
    let head = active_head_hex(&fleet, &root);
    let locator = locator_hex(&root);
    let mut expected = fleet.offsite_endpoints();
    expected.sort();
    assert_eq!(outbox_endpoints(&root), expected);

    // Restore claim at ack time: with every offsite proxy refusing, the
    // frozen workstation still pulls the new snapshot from the regionals.
    for &index in &[CENTRAL_A, CENTRAL_B, EAST] {
        fleet.nodes[index].proxy.set_mode(ProxyMode::Refuse);
    }
    let pull = fleet.run_ok(&ws2, &["pull", "--force"]);
    assert!(
        pull.contains("Successfully synchronized"),
        "regional-only pull must succeed: {pull}"
    );
    assert_eq!(fs::read_to_string(ws2.join(".env")).unwrap(), CONTENT_V2);

    // Heal and drain: offsite converges on the same head.
    for &index in &[CENTRAL_A, CENTRAL_B, EAST] {
        fleet.nodes[index].proxy.set_mode(ProxyMode::Open);
    }
    drain(&root, &fleet).await;
    assert!(outbox_endpoints(&root).is_empty());
    for (index, node) in fleet.nodes.iter().enumerate() {
        assert!(
            holds_head(node, &locator, &head),
            "operator {index} must hold the head after heal+drain"
        );
    }
}

/// (c) Partitions at ack time: the ack moves to slower domains or fails;
/// it is never granted below k domains, and the same-host operator in
/// `local=` never counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partitions_delay_or_refuse_the_quorum_ack() {
    let mut fleet = Fleet::new("part", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, true).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    fleet.run_ok(&root, &["push", "-m", "base", "--ack", "all"]);
    let edit_and_push_quorum = |fleet: &Fleet, content: &str, msg: &str| {
        fs::write(root.join(".env"), content).unwrap();
        fleet.run(
            &root,
            &["push", "-m", msg, "--ack", "quorum", "--replicas", "2"],
        )
    };

    // One regional down: the ack still lands (metro-a plus an offsite
    // domain) and the downed regional is queued like any pending
    // endpoint.
    fleet.nodes[METRO_B].proxy.set_mode(ProxyMode::Refuse);
    let output = edit_and_push_quorum(&fleet, "SYNTHETIC_WAN=one-down\n", "one-down");
    assert!(
        output.status.success(),
        "quorum with one regional down must succeed via offsite: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("(2/2 independent replicas"), "{out}");
    assert!(
        outbox_endpoints(&root).contains(&fleet.endpoint(METRO_B)),
        "the downed regional must be queued in the outbox"
    );
    fleet.nodes[METRO_B].proxy.set_mode(ProxyMode::Open);
    drain(&root, &fleet).await;
    // A catch-up pass also supersedes rows for endpoints that already
    // converged; a second drain must leave nothing behind.
    drain(&root, &fleet).await;
    assert!(outbox_endpoints(&root).is_empty());

    // Both regionals down: two distinct offsite domains carry the ack.
    fleet.nodes[METRO_A].proxy.set_mode(ProxyMode::Refuse);
    fleet.nodes[METRO_B].proxy.set_mode(ProxyMode::Refuse);
    let output = edit_and_push_quorum(&fleet, "SYNTHETIC_WAN=both-down\n", "both-down");
    assert!(
        output.status.success(),
        "quorum from two offsite domains must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fleet.nodes[METRO_A].proxy.set_mode(ProxyMode::Open);
    fleet.nodes[METRO_B].proxy.set_mode(ProxyMode::Open);
    drain(&root, &fleet).await;
    drain(&root, &fleet).await;
    assert!(outbox_endpoints(&root).is_empty());

    // Every off-host domain but one down, same-host operator up: k = 2
    // independent domains is impossible and the ack must be refused.
    // The snapshot stays queued locally (that refusal is the point).
    for &index in &[METRO_A, METRO_B, EAST] {
        fleet.nodes[index].proxy.set_mode(ProxyMode::Refuse);
    }
    let output = edit_and_push_quorum(&fleet, "SYNTHETIC_WAN=impossible\n", "impossible");
    assert!(
        !output.status.success(),
        "placement-impossible quorum must fail even with local= up: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("RemoteDurable"),
        "a refused ack must never print durable"
    );
    for &index in &[METRO_A, METRO_B, EAST] {
        fleet.nodes[index].proxy.set_mode(ProxyMode::Open);
    }
    // Heal: wait-for-all replicates the queued snapshot everywhere.
    fleet.run_ok(&root, &["push", "-m", "catch-up", "--ack", "all"]);
    drain(&root, &fleet).await;
    assert!(outbox_endpoints(&root).is_empty());
    let _ = &mut fleet;
}

/// (d) Offsite partition during drain: rows retry with visible state,
/// then drain once healed. (e) An operator restart on the same data
/// dir mid-drain converges with no duplicate log entries. (f) is
/// covered by the catch-up `push --ack all` here and in partition tests:
/// it waits for every operator and clears superseded rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_retries_through_partition_and_operator_restart() {
    let mut fleet = Fleet::new("drain", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, false).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    // Blackhole offsite during the quorum push so all three rows are
    // queued deterministically, whatever the pipeline races do.
    fleet.set_offsite_mode(ProxyMode::Blackhole);
    fleet.run_ok(
        &root,
        &["push", "-m", "quorum", "--ack", "quorum", "--replicas", "2"],
    );
    let head = active_head_hex(&fleet, &root);
    let locator = locator_hex(&root);

    // Partition one offsite operator; one drain pass must complete the
    // other two and leave a visibly failed row for the partitioned one.
    fleet.nodes[CENTRAL_A].proxy.set_mode(ProxyMode::Open);
    fleet.nodes[CENTRAL_B].proxy.set_mode(ProxyMode::Open);
    fleet.nodes[EAST].proxy.set_mode(ProxyMode::Refuse);
    drain(&root, &fleet).await;
    let rows = open_store(&root).list_offsite_outbox().unwrap();
    assert_eq!(rows.len(), 1, "only the partitioned endpoint stays queued");
    assert_eq!(rows[0].endpoint, fleet.endpoint(EAST));
    assert!(rows[0].attempts >= 1, "the failed drain pass is recorded");
    assert!(
        rows[0].last_error.is_some(),
        "the failure reason is recorded"
    );
    let summary = open_store(&root).offsite_outbox_summary().unwrap();
    assert_eq!(summary.entries, 1);
    assert_eq!(summary.failed_entries, 1);
    assert!(!holds_head(&fleet.nodes[EAST], &locator, &head));

    // Heal, then restart the operator (same dir, same key, proxy keeps
    // its address) before the next drain: the rebuilt authorization
    // state accepts the replay and the log gains exactly one head.
    fleet.nodes[EAST].proxy.set_mode(ProxyMode::Open);
    fleet.restart(EAST).await;
    drain(&root, &fleet).await;
    assert!(outbox_endpoints(&root).is_empty());
    assert!(holds_head(&fleet.nodes[EAST], &locator, &head));
    assert_eq!(count_heads(&fleet.nodes[EAST], &locator, &head), 1);

    // (f) Rollback semantics: wait-for-all leaves nothing queued.
    fs::write(root.join(".env"), CONTENT_V2).unwrap();
    fleet.run_ok(&root, &["push", "-m", "wait-all", "--ack", "all"]);
    let head2 = active_head_hex(&fleet, &root);
    for (index, node) in fleet.nodes.iter().enumerate() {
        assert!(
            holds_head(node, &locator, &head2),
            "ack-all must leave operator {index} holding the newest head"
        );
    }
    assert!(outbox_endpoints(&root).is_empty());
    let _ = &mut fleet;
}

/// An operator that is down and owes more old rows than one drain pass
/// handles does not keep the other operators from getting their replicas.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backlog_for_one_operator_does_not_block_the_others() {
    let fleet = Fleet::new("backlog", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, false).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    // Queued before the push, so these rows are the oldest in the outbox.
    let backlog = ciphervault_agent::watcher::OFFSITE_DRAIN_BATCH + 4;
    for index in 0..backlog {
        let id = [u8::try_from(index).unwrap(); 32];
        open_store(&root)
            .record_durable_ack(&id, &id, &[fleet.endpoint(EAST)])
            .unwrap();
    }
    fleet.set_offsite_mode(ProxyMode::Blackhole);
    fleet.run_ok(
        &root,
        &["push", "-m", "quorum", "--ack", "quorum", "--replicas", "2"],
    );
    let head = active_head_hex(&fleet, &root);
    let locator = locator_hex(&root);

    fleet.set_offsite_mode(ProxyMode::Open);
    fleet.nodes[EAST].proxy.set_mode(ProxyMode::Refuse);
    drain(&root, &fleet).await;
    assert_eq!(outbox_endpoints(&root), vec![fleet.endpoint(EAST)]);
    for index in [CENTRAL_A, CENTRAL_B] {
        assert!(
            holds_head(&fleet.nodes[index], &locator, &head),
            "operator {index} must hold the head after one drain pass"
        );
    }
}

// ---------------------------------------------------------------------------
// Latency matrix (ignored): v1/v2 x --ack all/quorum x CLI process /
// resident pool over a regional-RTT sweep, offsite fixed at 240 ms RTT.
// Each cell prints the loopback bench's summary JSON shape plus the
// model prediction and residual for that cell.
// ---------------------------------------------------------------------------

fn bench_summary(label: &str, samples: &mut [Duration]) -> String {
    samples.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let pct = |p: f64| {
        let k = (samples.len() - 1) as f64 * p;
        let lo = k.floor() as usize;
        let hi = (lo + 1).min(samples.len() - 1);
        ms(samples[lo]) + (ms(samples[hi]) - ms(samples[lo])) * (k - lo as f64)
    };
    format!(
        "{{\"case\":\"{label}\",\"n\":{},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3},\"min_ms\":{:.3},\"max_ms\":{:.3}}}",
        samples.len(),
        pct(0.50),
        pct(0.95),
        pct(0.99),
        ms(samples[0]),
        ms(samples[samples.len() - 1]),
    )
}

fn p50_of(samples: &[Duration]) -> f64 {
    let mut sorted: Vec<Duration> = samples.to_vec();
    sorted.sort();
    sorted[sorted.len() / 2].as_secs_f64() * 1000.0
}

fn resident_genesis(vault_id: &[u8; 32], key: &SigningKey) -> Vec<u8> {
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: key.verifying_key().as_bytes().to_vec(),
        recovery_encryption_pk: vec![7u8; 32],
        policy_digest: vec![0u8; 32],
        created_at_utc: chrono::Utc::now().timestamp().max(0) as u64,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(key).unwrap();
    to_canonical_cbor(&genesis).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "emulated-WAN latency matrix; run explicitly with --ignored --nocapture"]
async fn emulated_wan_latency_matrix() {
    use ciphervault_storage::{OperatorConnectionCache, OperatorTopology};

    // (one-way microseconds, samples for quorum cells); ack-all cells
    // wait on the 240 ms offsite fleet, so they take 10 throughout.
    let sweep: [(u64, usize); 5] = [
        (1_000, 20),
        (2_500, 20),
        (5_000, 20),
        (12_500, 10),
        (25_000, 10),
    ];
    const ACK_ALL_SAMPLES: usize = 10;

    let fleet = Fleet::new(
        "matrix",
        Duration::from_micros(1_000),
        Duration::from_millis(120),
        false,
    )
    .await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    fleet.run_ok(&root, &["push", "-m", "baseline", "--ack", "all"]);

    struct Cell {
        label: String,
        samples: Vec<Duration>,
        failures: usize,
        round_trips: f64,
        effective_rtt_ms: f64,
        group: String,
    }
    let mut cells: Vec<Cell> = Vec::new();
    let mut counter = 0u64;

    // CLI-process cells. Steady-state model counts (docs section 2): a
    // real push has n=6 closure objects, B=3 bootstrap records, c=4;
    // v1 = 14 round trips after the first push, v2 = 6 with u=3 new
    // objects. A fresh process adds one connection RTT (TCP; TLS is
    // plain HTTP here and excluded, see section 4.5).
    for proto in ["v1", "v2"] {
        for ack in ["all", "quorum"] {
            for &(one_way_us, quorum_samples) in &sweep {
                let regionals = Duration::from_micros(one_way_us);
                fleet.nodes[METRO_A]
                    .proxy
                    .set_delay(regionals, Duration::ZERO);
                fleet.nodes[METRO_B]
                    .proxy
                    .set_delay(regionals, Duration::ZERO);
                let samples_n = if ack == "all" {
                    ACK_ALL_SAMPLES
                } else {
                    quorum_samples
                };
                let mut samples = Vec::with_capacity(samples_n);
                let mut failures = 0usize;
                for _ in 0..samples_n {
                    counter += 1;
                    fs::write(root.join(".env"), format!("SYNTHETIC_WAN=cell{counter}\n")).unwrap();
                    let mut command = fleet.cli(
                        &root,
                        &["push", "-m", "matrix", "--ack", ack, "--replicas", "2"],
                    );
                    if proto == "v1" {
                        command.env(ciphervault_storage::pool::PUSH_PROTOCOL_ENV, "v1");
                    }
                    let started = Instant::now();
                    let output = command.output().unwrap();
                    // A failed sample is recorded, not retried and not
                    // silently dropped: on this workstation rare pushes
                    // die to the >15 s filesystem stalls of section 4.4.
                    if output.status.success() {
                        samples.push(started.elapsed());
                    } else {
                        failures += 1;
                        eprintln!(
                            "matrix sample failed ({proto}/{ack}): {}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                    }
                }
                assert!(
                    failures * 5 <= samples_n,
                    "cell {proto}/{ack} r{one_way_us}us lost {failures}/{samples_n} samples"
                );
                // Quorum cells intentionally leave outbox rows behind;
                // the fleet is disposable and rows do not affect timing.
                let round_trips = if proto == "v1" { 15.0 } else { 7.0 }; // +1 connection RTT
                let effective_rtt = if ack == "all" {
                    240.0
                } else {
                    one_way_us as f64 / 500.0
                };
                eprintln!(
                    "cell cli_{proto}_ack-{ack} r{}ms done: {} ok, {failures} failed",
                    one_way_us as f64 / 1000.0,
                    samples.len()
                );
                cells.push(Cell {
                    label: format!("cli_{proto}_ack-{ack}_r{}ms", one_way_us as f64 / 1000.0),
                    samples,
                    failures,
                    round_trips,
                    effective_rtt_ms: effective_rtt,
                    group: format!("cli_{proto}_{ack}"),
                });
            }
        }
    }

    // Resident-pool cells: one 4 KiB object plus genesis per sample
    // (n=1, B=1): v1 = 9 sequential requests per operator against these
    // v2 operators (identity rides the challenge), v2 = 6. No new
    // connections per push beyond the warmed cache, so no setup term.
    let cache = OperatorConnectionCache::new();
    for proto in ["v1", "v2"] {
        for ack in ["all", "quorum"] {
            for &(one_way_us, quorum_samples) in &sweep {
                let regionals = Duration::from_micros(one_way_us);
                fleet.nodes[METRO_A]
                    .proxy
                    .set_delay(regionals, Duration::ZERO);
                fleet.nodes[METRO_B]
                    .proxy
                    .set_delay(regionals, Duration::ZERO);
                if proto == "v1" {
                    std::env::set_var(ciphervault_storage::pool::PUSH_PROTOCOL_ENV, "v1");
                } else {
                    std::env::remove_var(ciphervault_storage::pool::PUSH_PROTOCOL_ENV);
                }
                let samples_n = if ack == "all" {
                    ACK_ALL_SAMPLES
                } else {
                    quorum_samples
                };
                let mut samples = Vec::with_capacity(samples_n);
                let mut failures = 0usize;
                for _ in 0..samples_n {
                    let vault_id: [u8; 32] = rand::random();
                    let key = generate_signing_key();
                    let bytes: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
                    let cid = compute_digest(&bytes);
                    let closure: [u8; 32] = rand::random();
                    let locator: [u8; 32] = rand::random();
                    let genesis = resident_genesis(&vault_id, &key);
                    let (pool, _reused) = cache.pool(fleet.endpoints());
                    let pool = pool.with_topology(OperatorTopology::parse(&fleet.regions()));
                    let objects = [(cid, bytes.clone())];
                    let started = Instant::now();
                    let outcome: Result<usize, ciphervault_storage::StorageError> = if ack == "all"
                    {
                        pool.replicate_and_verify_with_endpoints(
                            &vault_id,
                            &key,
                            &objects,
                            &closure,
                            bytes.len() as u64,
                            30,
                            &locator,
                            &genesis,
                            std::slice::from_ref(&genesis),
                            2,
                        )
                        .await
                        .map(|receipts| receipts.len())
                    } else {
                        pool.replicate_until_durable(
                            &vault_id,
                            &key,
                            &objects,
                            &closure,
                            bytes.len() as u64,
                            30,
                            &locator,
                            &genesis,
                            std::slice::from_ref(&genesis),
                            2,
                        )
                        .await
                        .map(|durable| durable.receipts.len())
                    };
                    match outcome {
                        Ok(_) => samples.push(started.elapsed()),
                        Err(error) => {
                            failures += 1;
                            eprintln!("resident sample failed ({proto}/{ack}): {error}");
                        }
                    }
                }
                assert!(
                    failures * 5 <= samples_n,
                    "cell resident {proto}/{ack} r{one_way_us}us lost {failures}/{samples_n}"
                );
                eprintln!(
                    "cell resident_{proto}_ack-{ack} r{}ms done: {} ok, {failures} failed",
                    one_way_us as f64 / 1000.0,
                    samples.len()
                );
                let round_trips = if proto == "v1" { 9.0 } else { 6.0 };
                let effective_rtt = if ack == "all" {
                    240.0
                } else {
                    one_way_us as f64 / 500.0
                };
                cells.push(Cell {
                    label: format!(
                        "resident_{proto}_ack-{ack}_r{}ms",
                        one_way_us as f64 / 1000.0
                    ),
                    samples,
                    failures,
                    round_trips,
                    effective_rtt_ms: effective_rtt,
                    group: format!("resident_{proto}_{ack}"),
                });
            }
        }
    }
    std::env::remove_var(ciphervault_storage::pool::PUSH_PROTOCOL_ENV);

    // Floor per group: the r=1ms cell's p50 minus its model term. For
    // ack-all groups the model term is RTT-flat (offsite-bound), so the
    // floor is read off the first cell the same way.
    let mut floors: std::collections::HashMap<String, f64> = std::collections::HashMap::new();
    for cell in &cells {
        floors.entry(cell.group.clone()).or_insert_with(|| {
            (p50_of(&cell.samples) - cell.round_trips * cell.effective_rtt_ms).max(0.0)
        });
    }
    for cell in &mut cells {
        let model_ms = floors[&cell.group] + cell.round_trips * cell.effective_rtt_ms;
        let residual = p50_of(&cell.samples) - model_ms;
        println!(
            "{} {{\"failures\":{},\"model_rt\":{},\"model_rtt_ms\":{},\"floor_ms\":{:.3},\"model_ms\":{:.3},\"residual_p50_ms\":{:.3}}}",
            bench_summary(&cell.label.clone(), &mut cell.samples),
            cell.failures,
            cell.round_trips,
            cell.effective_rtt_ms,
            floors[&cell.group],
            model_ms,
            residual,
        );
    }
}

/// Durability window (ignored): with the real agent drain running on
/// its production 30 s cadence against the harness, how long from a
/// quorum ack (the CLI process exiting) until every offsite operator
/// holds the new head? The watcher is the production `VaultWatcher`
/// drain itself, driven from the test at the same cadence `run_loop`
/// uses; its file-watching capture loop is not started, so pushes come
/// only from the timed CLI invocations below.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "durability-window measurement; run explicitly with --ignored --nocapture"]
async fn emulated_wan_durability_window() {
    // VaultWatcher wraps a rusqlite store and is not Sync, so the
    // cadence task below is a local task, like the real agent's single
    // worker loop.
    tokio::task::LocalSet::new()
        .run_until(durability_window_body())
        .await;
}

async fn durability_window_body() {
    const PUSHES: usize = 10;
    let fleet = Fleet::new("window", REGIONAL_ONE_WAY, OFFSITE_ONE_WAY, false).await;
    let root = fleet.base.join("vault");
    fleet.init_vault(&root, CONTENT_V1);
    fleet.run_ok(&root, &["push", "-m", "baseline", "--ack", "all"]);

    use_vault_keystore(&root);
    let watcher = ciphervault_agent::VaultWatcher::new(ciphervault_agent::WatcherConfig {
        root_dir: root.clone(),
        debounce: Duration::from_secs(1),
        replicate_remote: true,
        operators: fleet.endpoints(),
        dry_run: false,
    })
    .unwrap();
    let agent = tokio::task::spawn_local(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if watcher.drain_offsite_outbox().await.is_err() {
                // A failed pass is recorded per row in the outbox;
                // the loop keeps the cadence like the real agent.
            }
        }
    });

    let mut windows = Vec::with_capacity(PUSHES);
    for push in 0..PUSHES {
        fs::write(root.join(".env"), format!("SYNTHETIC_WAN=window{push}\n")).unwrap();
        let out = fleet.run_ok(
            &root,
            &["push", "-m", "window", "--ack", "quorum", "--replicas", "2"],
        );
        assert!(out.contains("RemoteDurable"), "push output: {out}");
        let acked_at = Instant::now();
        let head = active_head_hex(&fleet, &root);
        let locator = locator_hex(&root);
        let deadline = acked_at + Duration::from_secs(180);
        let converged_at = loop {
            let all = [CENTRAL_A, CENTRAL_B, EAST]
                .iter()
                .all(|&index| holds_head(&fleet.nodes[index], &locator, &head));
            if all {
                break Instant::now();
            }
            assert!(
                Instant::now() < deadline,
                "offsite did not converge within 180 s of the ack"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        windows.push(converged_at - acked_at);
    }
    agent.abort();
    assert!(outbox_endpoints(&root).is_empty());
    println!(
        "{}",
        bench_summary("durability_window_ack_to_offsite", &mut windows)
    );
}
