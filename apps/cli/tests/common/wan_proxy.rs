// Copyright (c) 2026 Samuel Avornyoh and CipherVault Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A loopback TCP delay proxy for emulated-WAN tests (WP10). Test code
//! only: nothing here is reachable from a production binary.
//!
//! One proxy sits in front of one operator. It forwards bytes in both
//! directions under a configurable one-way delay (so RTT = 2 x one-way),
//! a bounded seeded jitter, and a connection-setup cost: the upstream
//! connect is delayed by one RTT, standing in for the TCP handshake, so
//! the first response byte on a fresh connection lands about 2 RTT
//! after the client sent its request, and later round trips on the same
//! connection cost 1 RTT. TLS is not emulated (loopback is plain HTTP);
//! latency models add it separately.
//!
//! Each direction is a strict FIFO: a chunk is released at
//! `max(previous_release, received_at + delay)`, so bytes are never
//! reordered within a connection, as on a real link.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How a proxy treats new and existing connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyMode {
    /// Forward traffic under the configured delay.
    Open,
    /// Accept connections, then never forward or answer anything.
    Blackhole,
    /// Close new connections immediately and shut down existing ones.
    Refuse,
}

#[derive(Clone, Copy)]
struct ProxyConfig {
    one_way: Duration,
    jitter_max: Duration,
    mode: ProxyMode,
    upstream: SocketAddr,
}

struct Shared {
    config: Mutex<ProxyConfig>,
    accepted: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    next_conn: AtomicU64,
    seed: u64,
    stopped: AtomicBool,
    /// Clones of live client-side sockets, so Refuse can shut them down.
    /// Test-scale bookkeeping only; entries are pruned lazily.
    live: Mutex<Vec<TcpStream>>,
}

/// Tiny seeded RNG for bounded jitter (xorshift64*). Deterministic per
/// proxy seed and connection id, so emulated runs are reproducible.
struct JitterRng(u64);

impl JitterRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn jitter(&mut self, max: Duration) -> Duration {
        if max.is_zero() {
            return Duration::ZERO;
        }
        let micros = max.as_micros() as u64;
        Duration::from_micros(self.next_u64() % (micros + 1))
    }
}

/// Handle to a running proxy. The listening address stays stable for the
/// proxy's lifetime, including across upstream (operator) restarts:
/// point it at the new upstream with [`WanProxy::set_upstream`].
pub struct WanProxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
}

impl WanProxy {
    pub fn start(upstream: SocketAddr, one_way: Duration) -> std::io::Result<Self> {
        Self::start_with_seed(upstream, one_way, 0x5750_3130)
    }

    pub fn start_with_seed(
        upstream: SocketAddr,
        one_way: Duration,
        seed: u64,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        assert!(addr.ip().is_loopback(), "proxy must stay on loopback");
        let shared = Arc::new(Shared {
            config: Mutex::new(ProxyConfig {
                one_way,
                jitter_max: Duration::ZERO,
                mode: ProxyMode::Open,
                upstream,
            }),
            accepted: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            next_conn: AtomicU64::new(0),
            seed,
            stopped: AtomicBool::new(false),
            live: Mutex::new(Vec::new()),
        });
        let accept_shared = Arc::clone(&shared);
        let accept_thread = std::thread::spawn(move || loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    if accept_shared.stopped.load(Ordering::SeqCst) {
                        return;
                    }
                    accept_shared.accepted.fetch_add(1, Ordering::SeqCst);
                    let conn = accept_shared.next_conn.fetch_add(1, Ordering::SeqCst);
                    let conn_shared = Arc::clone(&accept_shared);
                    std::thread::spawn(move || handle_connection(conn_shared, stream, conn));
                }
                Err(_) => {
                    if accept_shared.stopped.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });
        Ok(Self {
            addr,
            shared,
            accept_thread: Some(accept_thread),
        })
    }

    /// `http://127.0.0.1:<port>`, as configured in the topology.
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn with_config(&self, update: impl FnOnce(&mut ProxyConfig)) {
        let mut config = self.shared.config.lock().unwrap_or_else(|e| e.into_inner());
        update(&mut config);
    }

    pub fn set_delay(&self, one_way: Duration, jitter_max: Duration) {
        self.with_config(|config| {
            config.one_way = one_way;
            config.jitter_max = jitter_max;
        });
    }

    pub fn set_upstream(&self, upstream: SocketAddr) {
        self.with_config(|config| config.upstream = upstream);
    }

    pub fn set_mode(&self, mode: ProxyMode) {
        self.with_config(|config| config.mode = mode);
        if mode == ProxyMode::Refuse {
            let live = self.shared.live.lock().unwrap_or_else(|e| e.into_inner());
            for stream in live.iter() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    pub fn connections_accepted(&self) -> u64 {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// Bytes forwarded client -> operator.
    pub fn bytes_up(&self) -> u64 {
        self.shared.bytes_up.load(Ordering::SeqCst)
    }

    /// Bytes forwarded operator -> client.
    pub fn bytes_down(&self) -> u64 {
        self.shared.bytes_down.load(Ordering::SeqCst)
    }
}

impl Drop for WanProxy {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        // Wake the accept loop so it can observe the stop flag.
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        let live = self.shared.live.lock().unwrap_or_else(|e| e.into_inner());
        for stream in live.iter() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn config_of(shared: &Shared) -> ProxyConfig {
    *shared.config.lock().unwrap_or_else(|e| e.into_inner())
}

fn handle_connection(shared: Arc<Shared>, client: TcpStream, conn: u64) {
    let config = config_of(&shared);
    match config.mode {
        ProxyMode::Refuse => {
            let _ = client.shutdown(Shutdown::Both);
        }
        ProxyMode::Blackhole => {
            if let Ok(clone) = client.try_clone() {
                shared
                    .live
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(clone);
            }
            // Hold the connection open, swallow whatever arrives, and
            // never answer, until stopped or shut down from outside.
            let mut client = client;
            let mut sink = [0u8; 4096];
            while !shared.stopped.load(Ordering::SeqCst) {
                match client.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        ProxyMode::Open => {
            // Connection-setup cost: the upstream connect is delayed by
            // one RTT before it is even started.
            if !config.one_way.is_zero() {
                std::thread::sleep(config.one_way * 2);
            }
            if shared.stopped.load(Ordering::SeqCst) {
                return;
            }
            if config_of(&shared).mode != ProxyMode::Open {
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
            let upstream_addr = config_of(&shared).upstream;
            let Ok(upstream) = TcpStream::connect(upstream_addr) else {
                let _ = client.shutdown(Shutdown::Both);
                return;
            };
            if let Ok(clone) = client.try_clone() {
                let mut live = shared.live.lock().unwrap_or_else(|e| e.into_inner());
                live.retain(|stream| stream.peer_addr().is_ok());
                live.push(clone);
            }
            let _ = client.set_nodelay(true);
            let _ = upstream.set_nodelay(true);
            let seed = shared.seed ^ conn.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let Ok(up_reader) = client.try_clone() else {
                return;
            };
            let Ok(mut up_writer) = upstream.try_clone() else {
                return;
            };
            let up_shared = Arc::clone(&shared);
            let upstream_thread = std::thread::spawn(move || {
                let counter = Arc::clone(&up_shared);
                pump(
                    up_reader,
                    &mut up_writer,
                    &up_shared,
                    seed,
                    &counter.bytes_up,
                );
                let _ = up_writer.shutdown(Shutdown::Write);
            });
            // operator -> client on this thread.
            let mut client_writer = client;
            let down_counter = Arc::clone(&shared);
            pump(
                upstream,
                &mut client_writer,
                &shared,
                seed ^ 0xA5A5_5A5A_DEAD_BEEF,
                &down_counter.bytes_down,
            );
            let _ = client_writer.shutdown(Shutdown::Write);
            let _ = upstream_thread.join();
        }
    }
}

/// Copies `from` to `to` under the FIFO release rule. A dedicated
/// reader timestamps each chunk as it arrives and hands it to the
/// writer, which releases it at `max(previous_release, arrival +
/// delay)`. Timestamping in the reader matters: if the sleeping writer
/// also read, a burst already queued in the kernel would look like it
/// arrived one delay per chunk and the link delay would stack per TCP
/// segment instead of applying once per burst.
fn pump(from: TcpStream, to: &mut TcpStream, shared: &Shared, seed: u64, counter: &AtomicU64) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<(Instant, Vec<u8>)>(64);
    let Ok(mut reader_stream) = from.try_clone() else {
        return;
    };
    let reader = std::thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match reader_stream.read(&mut buffer) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send((Instant::now(), buffer[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut rng = JitterRng(seed | 1);
    let mut next_release: Option<Instant> = None;
    for (arrived, chunk) in rx {
        let config = config_of(shared);
        if config.mode != ProxyMode::Open {
            break;
        }
        let release_at = arrived + config.one_way + rng.jitter(config.jitter_max);
        let release_at = match next_release {
            Some(previous) if previous > release_at => previous,
            _ => release_at,
        };
        next_release = Some(release_at);
        let now = Instant::now();
        if release_at > now {
            std::thread::sleep(release_at - now);
        }
        if to.write_all(&chunk).is_err() {
            break;
        }
        counter.fetch_add(chunk.len() as u64, Ordering::SeqCst);
    }
    // Unblock the reader if the writer stopped first (partition, error).
    let _ = from.shutdown(Shutdown::Read);
    let _ = reader.join();
}
