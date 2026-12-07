//! # CipherVault Operator Service
//!
//! Provides the immutable ciphertext object store, lease commitments, challenge-response
//! authentication, and append-only recovery logs for CipherVault.

pub mod chain_activation_v5;
pub mod chain_producer_v5;
pub mod chain_v5_api;
pub mod handlers;
pub mod log_api;
pub mod log_store;
pub mod log_witnessing;
pub mod metrics;
pub mod receipt_suite;
pub mod state;
pub mod swarm;
pub mod witness_api;
pub mod witness_store;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::CorsLayer;

pub use state::OperatorState;

/// Classifies a request path into a stable low-cardinality route label for
/// request spans. Dynamic segments (CIDs, locators) collapse to the route.
fn classify_route(path: &str) -> &'static str {
    if path == "/metrics" || path == "/healthz" || path == "/v1/info" {
        return "meta";
    }
    if (path.starts_with("/v1/objects/") && path.ends_with("/challenge"))
        || path == "/v2/objects/presence"
    {
        return "pos_challenge";
    }
    if path.starts_with("/v2/recovery/") {
        return "recovery";
    }
    if path.starts_with("/v1/objects/") {
        return "object";
    }
    if path.starts_with("/v1/leases") {
        return "lease";
    }
    if path.starts_with("/v1/recovery/") {
        return "recovery";
    }
    if path.starts_with("/v1/challenges") || path.starts_with("/v1/sessions") {
        return "auth";
    }
    if path.starts_with("/v1/peers") {
        return "peers";
    }
    if path.starts_with("/v1/auth/") {
        return "approvals";
    }
    if path.starts_with("/v1/chain") {
        return "chain";
    }
    if path.starts_with("/v1/log") {
        return "log";
    }
    if path.starts_with("/v1/witness") {
        return "witness";
    }
    if path.starts_with("/v1/identities") {
        return "identities";
    }
    if path.starts_with("/v1/vouchers") {
        return "vouchers";
    }
    "other"
}

/// Error-envelope middleware: rewrites text/plain error responses into the
/// standard JSON `{"code","error"}` shape (`ApiErrorBody`) so every
/// operator failure has one parseable contract. Success, redirect, and
/// already-structured bodies pass through untouched.
async fn json_error_envelope(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    if status.is_success() || status.is_redirection() {
        return response;
    }
    let is_text = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|content_type| content_type.starts_with("text/plain"));
    if !is_text {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let message = String::from_utf8_lossy(&bytes).into_owned();
    let envelope = serde_json::json!({ "code": status.as_u16(), "error": message });
    parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    // The body changes length. A nested service (such as `/v1/witness`)
    // has already set Content-Length for the old body, and a stale value
    // makes hyper abort the response.
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(envelope.to_string()))
}

/// Trace middleware (R11): extracts the client trace ID, echoes it back so
/// CLI/fleet callers can verify propagation, and records one request span.
async fn trace_middleware(
    State(state): State<Arc<OperatorState>>,
    request: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let route = classify_route(request.uri().path());
    let trace_id = request
        .headers()
        .get("x-ciphervault-trace-id")
        .and_then(|value| value.to_str().ok())
        .and_then(metrics::parse_trace_id);
    let mut response = next.run(request).await;
    let elapsed = started.elapsed();
    if let Ok(value) =
        axum::http::HeaderValue::from_str(&format!("app;dur={:.3}", elapsed.as_secs_f64() * 1000.0))
    {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("server-timing"),
            value,
        );
    }
    if let Some(id) = trace_id.as_deref() {
        if let Ok(value) = axum::http::HeaderValue::from_str(id) {
            response
                .headers_mut()
                .insert("x-ciphervault-trace-id", value);
        }
    }
    state.metrics.observe_request(
        route,
        response.status().as_u16(),
        elapsed,
        trace_id.as_deref(),
    );
    response
}

/// Default HTTP rate limit (requests per 60 s sliding window, per client
/// key) when `CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN` is unset. Sized for
/// bursty CLI pushes (challenge+put+verify per object at concurrency 8)
/// while capping floods; 0 disables the limiter.
pub const DEFAULT_HTTP_RATE_LIMIT_PER_MIN: u32 = 600;
/// Sliding window for the HTTP rate limiter.
const HTTP_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound on tracked client keys. Past this, untracked keys fail
/// closed (429) so the tracker itself cannot be memory-DoSed.
const MAX_HTTP_RATE_TRACKED_KEYS: usize = 4096;
/// Stricter rate tier for anonymous recovery-log reads (capability URLs are
/// unauthenticated by design; this bounds locator-guessing and log-scraping).
/// `CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN` overrides; 0 disables the extra
/// tier (global limiter still applies).
const DEFAULT_RECOVERY_READ_LIMIT_PER_MIN: u32 = 60;
/// Compaction rewrites the whole log, so it gets a much tighter budget than
/// the global write tier. `CIPHERVAULT_RECOVERY_COMPACT_LIMIT_PER_MIN`
/// overrides; 0 disables the extra tier (global limiter still applies).
const DEFAULT_RECOVERY_COMPACT_LIMIT_PER_MIN: u32 = 6;
/// Expiry deletes objects and rewrites the log; keep it on the same tight tier
/// as compaction. `CIPHERVAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN` overrides.
const DEFAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN: u32 = 6;

fn recovery_expiry_limit_per_min() -> u32 {
    match std::env::var("CIPHERVAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN")
        .ok()
        .as_deref()
    {
        Some(value) if !value.trim().is_empty() => match value.trim().parse::<u32>() {
            Ok(limit) => limit,
            Err(_) => {
                eprintln!(
                    "operator limit CIPHERVAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN={value} invalid; using default {DEFAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN}"
                );
                DEFAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN
            }
        },
        _ => DEFAULT_RECOVERY_EXPIRY_LIMIT_PER_MIN,
    }
}

fn recovery_compact_limit_per_min() -> u32 {
    match std::env::var("CIPHERVAULT_RECOVERY_COMPACT_LIMIT_PER_MIN")
        .ok()
        .as_deref()
    {
        Some(value) if !value.trim().is_empty() => match value.trim().parse::<u32>() {
            Ok(limit) => limit,
            Err(_) => {
                eprintln!(
                    "operator limit CIPHERVAULT_RECOVERY_COMPACT_LIMIT_PER_MIN={value} invalid; using default {DEFAULT_RECOVERY_COMPACT_LIMIT_PER_MIN}"
                );
                DEFAULT_RECOVERY_COMPACT_LIMIT_PER_MIN
            }
        },
        _ => DEFAULT_RECOVERY_COMPACT_LIMIT_PER_MIN,
    }
}

fn recovery_read_limit_per_min() -> u32 {
    match std::env::var("CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN")
        .ok()
        .as_deref()
    {
        Some(value) if !value.trim().is_empty() => match value.trim().parse::<u32>() {
            Ok(limit) => limit,
            Err(_) => {
                eprintln!(
                    "operator limit CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN={value} invalid; using default {DEFAULT_RECOVERY_READ_LIMIT_PER_MIN}"
                );
                DEFAULT_RECOVERY_READ_LIMIT_PER_MIN
            }
        },
        _ => DEFAULT_RECOVERY_READ_LIMIT_PER_MIN,
    }
}

fn http_rate_limit_per_min() -> u32 {
    match std::env::var("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN")
        .ok()
        .map(|value| value.trim().to_string())
    {
        Some(value) if !value.is_empty() => match value.parse::<u32>() {
            Ok(limit) => limit,
            Err(_) => {
                eprintln!(
                    "operator limit CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN={value} invalid; using default {DEFAULT_HTTP_RATE_LIMIT_PER_MIN}"
                );
                DEFAULT_HTTP_RATE_LIMIT_PER_MIN
            }
        },
        _ => DEFAULT_HTTP_RATE_LIMIT_PER_MIN,
    }
}

/// Per-client sliding-window HTTP limiter. Mirrors the P2P `rpc_allowed`
/// posture: bounded tracker, opportunistic hygiene, 429 before auth/serve.
#[derive(Clone)]
struct HttpRateLimiter {
    hits: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    limit: u32,
}

impl HttpRateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            hits: Arc::new(Mutex::new(HashMap::new())),
            limit,
        }
    }

    fn allowed(&self, key: &str) -> bool {
        Self::allowed_at(
            &mut state::lock_or_recover(&self.hits, "http_rate_limit"),
            key,
            self.limit,
            Instant::now(),
        )
    }

    fn allowed_at(
        hits: &mut HashMap<String, VecDeque<Instant>>,
        key: &str,
        limit: u32,
        now: Instant,
    ) -> bool {
        let window_start = now.checked_sub(HTTP_RATE_WINDOW);
        // Opportunistic hygiene past half capacity: evict keys with no
        // in-window hits so growth stays proportional to ACTUAL recent
        // requesters, not to every key ever seen.
        if hits.len() > MAX_HTTP_RATE_TRACKED_KEYS / 2 {
            hits.retain(|_, times| {
                while window_start.is_some_and(|start| times.front().is_some_and(|t| *t <= start)) {
                    times.pop_front();
                }
                !times.is_empty()
            });
        }
        if !hits.contains_key(key) && hits.len() >= MAX_HTTP_RATE_TRACKED_KEYS {
            return false;
        }
        let times = hits.entry(key.to_string()).or_default();
        while window_start.is_some_and(|start| times.front().is_some_and(|t| *t <= start)) {
            times.pop_front();
        }
        if times.len() >= limit as usize {
            return false;
        }
        times.push_back(now);
        true
    }
}

/// Connection identity for rate limiting. Only explicitly trusted proxies
/// may supply forwarding information; direct callers cannot rotate XFF.
fn http_client_key(request: &Request) -> String {
    let Some(ConnectInfo(addr)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return "unknown".to_string();
    };
    let trusted_proxies: Vec<std::net::IpAddr> =
        std::env::var("CIPHERVAULT_OPERATOR_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .filter_map(|entry| entry.trim().parse().ok())
            .collect();
    if trusted_proxies.contains(&addr.ip()) {
        if let Some(forwarded) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        {
            // Walk from the immediate proxy toward the client. A caller-supplied
            // leftmost address cannot bypass limits when a proxy appends its peer.
            for value in forwarded.split(',').rev() {
                let Ok(ip) = value.trim().parse::<std::net::IpAddr>() else {
                    break;
                };
                if !trusted_proxies.contains(&ip) {
                    return ip.to_string();
                }
            }
        }
    }
    addr.ip().to_string()
}

/// HTTP flood guard: over-limit callers get a pre-shaped 429 JSON envelope
/// before trace/auth/serve burn any real work. Outermost route layer so
/// spans still record the rejection.
async fn http_rate_limit(
    State(limiter): State<HttpRateLimiter>,
    request: Request,
    next: Next,
) -> Response {
    if limiter.limit == 0 {
        return next.run(request).await;
    }
    if limiter.allowed(&http_client_key(&request)) {
        return next.run(request).await;
    }
    let body = serde_json::json!({"code": 429, "error": "http rate limit exceeded"});
    (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response()
}

/// Last-resort panic catcher (outermost layer): a panicking handler or
/// middleware becomes a 500 JSON envelope in the standard `{"code","error"}`
/// shape instead of a dropped connection. A panic also poisons any mutex
/// the panicking task held; those recover via `lock_or_recover`.
fn panic_response(_: Box<dyn std::any::Any + Send>) -> Response {
    let body = serde_json::json!({ "code": 500, "error": "INTERNAL_PANIC_CAUGHT" });
    (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response()
}

#[cfg(test)]
async fn test_panic_handler() -> &'static str {
    panic!("intentional test panic for CatchPanicLayer verification");
}

/// Constructs the Axum application router for the operator service.
pub fn create_router(state: Arc<OperatorState>) -> Router {
    let router = Router::new()
        .route("/v1/info", get(handlers::get_info))
        .route("/healthz", get(handlers::get_health))
        .route("/metrics", get(handlers::get_metrics))
        .route("/v1/challenges", post(handlers::post_challenge))
        .route("/v1/sessions", post(handlers::post_session))
        .route("/v1/sessions/revoke", post(handlers::post_revoke_session))
        .route(
            "/v1/identities",
            get(handlers::get_enrolled_identities).post(handlers::post_enroll_identity),
        )
        .route(
            "/v1/identities/revoke",
            post(handlers::post_revoke_identity),
        )
        .route("/v1/vouchers", post(handlers::post_issue_voucher))
        .route(
            "/v1/objects/{cid}",
            put(handlers::put_object).get(handlers::get_object),
        )
        .route(
            "/v1/objects/{cid}/challenge",
            post(handlers::post_object_challenge),
        )
        // Push v2 (WP6): batched presence proofs and an ordered batch
        // append. Both are session-authenticated, so they sit on the global
        // limiter only; the batch append also replaces the anonymous
        // discovery read a v1 push spends on the 60/min recovery-read tier.
        .route(
            "/v2/objects/presence",
            post(handlers::post_objects_presence),
        )
        .route(
            "/v2/recovery/{locator}/records",
            post(handlers::post_recovery_records_batch),
        )
        .route(
            "/v1/leases",
            post(handlers::post_lease).get(handlers::list_leases),
        )
        .route("/v1/leases/{id}/renew", post(handlers::post_renew_lease))
        .route(
            "/v1/recovery/{locator}/records",
            post(handlers::post_recovery_record),
        )
        .route(
            "/v1/recovery/{locator}/compact",
            post(handlers::post_recovery_compact).route_layer(middleware::from_fn_with_state(
                HttpRateLimiter::new(recovery_compact_limit_per_min()),
                http_rate_limit,
            )),
        )
        .route(
            "/v1/recovery/{locator}/expire",
            post(handlers::post_recovery_expire).route_layer(middleware::from_fn_with_state(
                HttpRateLimiter::new(recovery_expiry_limit_per_min()),
                http_rate_limit,
            )),
        )
        .route(
            "/v1/recovery/{locator}/records",
            // Anonymous capability-URL reads get their own stricter tier
            // (default 60/min vs 600 global) to bound locator-guessing.
            get(handlers::get_recovery_records).route_layer(middleware::from_fn_with_state(
                HttpRateLimiter::new(recovery_read_limit_per_min()),
                http_rate_limit,
            )),
        )
        // Dynamic P2P Peer Gossip routes
        .route("/v1/peers/announce", post(handlers::post_peer_announce))
        .route("/v1/peers", get(handlers::get_peers))
        .route("/v1/peers/self", get(handlers::get_self_peer))
        .route("/v1/peers/p2p", get(handlers::get_p2p_info))
        // Verified community join routes: join + refresh are public (the
        // ticket / node-key signature is the authorization); join-requests
        // accepts inbound applications (public submit, control-plane list);
        // resolve is the admin decision on one request; membership and
        // graduation are control-plane administration.
        .route("/v1/peers/join", post(handlers::post_peer_join))
        .route(
            "/v1/peers/join-requests",
            post(handlers::post_peer_join_request).get(handlers::get_peer_join_requests),
        )
        .route(
            "/v1/peers/join-requests/{request_id}/resolve",
            post(handlers::post_peer_join_request_resolve),
        )
        .route(
            "/v1/peers/join/refresh",
            post(handlers::post_peer_join_refresh),
        )
        .route("/v1/peers/membership", get(handlers::get_peer_membership))
        .route("/v1/peers/admissions", get(handlers::get_peer_admissions))
        .route(
            "/v1/peers/{id}/graduate",
            post(handlers::post_peer_graduate),
        )
        // Sovereign chain sync: catch-up reads are public; proposal
        // publication is public too (envelopes self-authenticate).
        .route("/v1/chain/publish", post(handlers::post_chain_publish))
        // CipherChain v5 (ADR-019): envelopes self-authenticate, so
        // publication is public; transaction intake needs a vault session,
        // and the pool caps each device.
        .route(
            "/v1/chain/v5/publish",
            post(chain_v5_api::post_chain_publish_v5),
        )
        .route("/v1/chain/v5/tx", post(chain_v5_api::post_chain_tx_v5))
        // Transparency log (ADR-014 Phase 2): submission needs a vault
        // session; tiles, checkpoints and proofs are public verifiable
        // data. Axum matches the concrete routes before the tile
        // wildcard, so `tile/...` never shadows them.
        .route("/v1/log/add", post(log_api::post_log_add))
        .route("/v1/log/info", get(log_api::get_log_info))
        .route("/v1/log/checkpoint", get(log_api::get_log_checkpoint))
        .route(
            "/v1/log/checkpoint/witnessed",
            get(log_api::get_log_witnessed_checkpoint),
        )
        .route("/v1/log/inclusion/{index}", get(log_api::get_log_inclusion))
        .route("/v1/log/consistency", get(log_api::get_log_consistency))
        .route("/v1/log/lookup/{commitment}", get(log_api::get_log_lookup))
        .route("/v1/log/tile/{*path}", get(log_api::get_log_tile))
        // Witness (ADR-014 Phase 3): c2sp.org/tlog-witness, public by
        // design; it only acts on checkpoints signed by a trusted log key.
        .nest_service("/v1/witness", witness_api::router(state.witness_service()))
        // Out-of-Band Cryptographic Approval routes
        .route(
            "/v1/auth/challenges",
            post(handlers::post_approval_challenge),
        )
        .route(
            "/v1/auth/challenges/pending",
            get(handlers::get_pending_challenges),
        )
        .route(
            "/v1/auth/challenges/{id}",
            get(handlers::get_challenge_status),
        )
        .route(
            "/v1/auth/challenges/{id}/approve",
            post(handlers::post_submit_approval),
        );
    #[cfg(test)]
    let router = router.route("/__test_panic", get(test_panic_handler));
    router
        // Operator APIs are consumed by the dashboard backend and authenticated clients.
        // Do not grant arbitrary browser origins access to operator responses.
        // Envelope first (inner): trace stays outermost so spans and the
        // trace-ID echo cover the rewritten body too.
        .route_layer(middleware::from_fn(json_error_envelope))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            trace_middleware,
        ))
        // Flood guard outermost of the route layers (inside CORS/body
        // limit): 429s still get trace spans, but no auth/serve work.
        .route_layer(middleware::from_fn_with_state(
            HttpRateLimiter::new(http_rate_limit_per_min()),
            http_rate_limit,
        ))
        .layer(
            CorsLayer::new()
                .allow_methods([
                    axum::http::Method::GET,
                    axum::http::Method::POST,
                    axum::http::Method::PUT,
                ])
                .allow_headers([
                    axum::http::header::AUTHORIZATION,
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderName::from_static("x-ciphervault-id"),
                    axum::http::HeaderName::from_static("x-ciphervault-account-id"),
                    axum::http::HeaderName::from_static("x-ciphervault-device-id"),
                    axum::http::HeaderName::from_static("x-ciphervault-service-token"),
                    axum::http::HeaderName::from_static("x-ciphervault-trace-id"),
                ]),
        )
        .layer(DefaultBodyLimit::max(state::max_object_size()))
        // Outermost: added last so a panic anywhere below — handlers,
        // envelope, trace, CORS, body limit — becomes a 500 JSON envelope.
        .layer(CatchPanicLayer::custom(panic_response))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn p2p_info_reports_unavailable_without_swarm() {
        let root = std::env::temp_dir().join(format!("cv-p2pinfo-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new(
            "test".into(),
            root.clone(),
            ciphervault_crypto::generate_signing_key(),
        ));
        let response = create_router(state)
            .oneshot(Request::get("/v1/peers/p2p").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn info_response_reports_server_timing() {
        let root = std::env::temp_dir().join(format!("cv-servertiming-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new(
            "test".into(),
            root.clone(),
            ciphervault_crypto::generate_signing_key(),
        ));
        let response = create_router(state)
            .oneshot(Request::get("/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let timing = response
            .headers()
            .get("server-timing")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            timing.starts_with("app;dur="),
            "missing Server-Timing: {timing}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn panic_in_handler_returns_500_json_envelope() {
        let root = std::env::temp_dir().join(format!("cv-panic-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new(
            "test".into(),
            root.clone(),
            ciphervault_crypto::generate_signing_key(),
        ));
        let response = create_router(state)
            .oneshot(Request::get("/__test_panic").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["code"], 500);
        assert_eq!(value["error"], "INTERNAL_PANIC_CAUGHT");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn http_limiter_admits_up_to_limit_then_rejects() {
        let mut hits = HashMap::new();
        let now = Instant::now();
        for _ in 0..3 {
            assert!(HttpRateLimiter::allowed_at(&mut hits, "k", 3, now));
        }
        assert!(!HttpRateLimiter::allowed_at(&mut hits, "k", 3, now));
    }

    #[test]
    fn http_limiter_window_expiry_readmits() {
        let mut hits = HashMap::new();
        let start = Instant::now();
        assert!(HttpRateLimiter::allowed_at(&mut hits, "k", 1, start));
        assert!(!HttpRateLimiter::allowed_at(&mut hits, "k", 1, start));
        let later = start + HTTP_RATE_WINDOW + Duration::from_secs(1);
        assert!(HttpRateLimiter::allowed_at(&mut hits, "k", 1, later));
    }

    #[test]
    fn http_limiter_isolates_keys_and_caps_tracker() {
        let mut hits = HashMap::new();
        let now = Instant::now();
        assert!(HttpRateLimiter::allowed_at(&mut hits, "a", 1, now));
        // Independent key unaffected by a's exhaustion.
        assert!(HttpRateLimiter::allowed_at(&mut hits, "b", 1, now));
        assert!(!HttpRateLimiter::allowed_at(&mut hits, "a", 1, now));
        // Tracker cap fails closed for brand-new keys.
        for i in 0..MAX_HTTP_RATE_TRACKED_KEYS {
            hits.insert(format!("fill-{i}"), VecDeque::from([now]));
        }
        assert!(!HttpRateLimiter::allowed_at(
            &mut hits,
            "new-key",
            u32::MAX,
            now
        ));
    }

    #[test]
    fn direct_client_cannot_spoof_limit_identity_with_forwarding_headers() {
        let request = Request::builder()
            .uri("/v1/info")
            .header("x-forwarded-for", "192.0.2.8")
            .extension(ConnectInfo(
                "198.51.100.9:12345".parse::<SocketAddr>().unwrap(),
            ))
            .body(Body::empty())
            .unwrap();
        assert_eq!(http_client_key(&request), "198.51.100.9");
    }

    /// End to end through the real router: with a tiny limit, the fourth
    /// same-key request gets a pre-shaped 429 JSON envelope while a
    /// different client key sails through.
    #[tokio::test]
    async fn http_flood_gets_429_json_per_client_key() {
        std::env::set_var("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN", "3");
        let root = std::env::temp_dir().join(format!("cv-httplimit-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new(
            "test".into(),
            root.clone(),
            ciphervault_crypto::generate_signing_key(),
        ));
        let router = create_router(state);
        let get = |xff: &str| {
            Request::builder()
                .uri("/v1/info")
                .header("x-forwarded-for", xff)
                .extension(ConnectInfo(SocketAddr::new(xff.parse().unwrap(), 1234)))
                .body(Body::empty())
                .unwrap()
        };
        // Router clones share the Arc limiter state, so hits accumulate.
        for _ in 0..3 {
            let response = router.clone().oneshot(get("198.51.100.7")).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let response = router.clone().oneshot(get("198.51.100.7")).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["code"], 429);
        // A different client key is unaffected.
        let response = router.clone().oneshot(get("203.0.113.9")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        std::env::remove_var("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN");
        std::fs::remove_dir_all(root).unwrap();
    }
}
