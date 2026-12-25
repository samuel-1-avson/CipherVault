use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;

use ciphervault_storage::types::{
    AppendRecordResponse, ChallengeRequest, ChallengeResponse, LeaseReceipt, LeaseRequest,
    OperatorInfo, PeerDescriptor, PosBatchItem, PosBatchRequest, PosBatchResponse,
    RecoveryBatchRequest, RecoveryBatchResponse, RecoveryBatchResult, RecoveryRecordsResponse,
    SessionRequest, SessionResponse, FEATURE_PUSH_V2, MAX_POS_BATCH_BYTES, MAX_POS_BATCH_ITEMS,
    MAX_RECOVERY_BATCH_RECORDS,
};

use ciphervault_storage::invites::{JoinRefreshRequest, JoinRequest, JoinResponse};
use ciphervault_storage::vouchers::WriteVoucher;
use ciphervault_storage::StorageError;

use crate::state::OperatorState;

/// The operator-wide limit on concurrent disk operations.
fn io_limit() -> Arc<tokio::sync::Semaphore> {
    static IO_LIMIT: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    IO_LIMIT
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(16)))
        .clone()
}

/// Longest a [`brief_io`] request waits for a free slot.
const BRIEF_IO_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

async fn bounded_io<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    bounded_io_with_limit(io_limit(), operation).await
}

/// [`bounded_io`] for single proofs and lease calls. Clients do not retry
/// these on 503 (a refused lease drops the operator from the push), and a
/// waiting one holds no request body, so it queues for up to
/// [`BRIEF_IO_WAIT`] before it is refused.
async fn brief_io<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    brief_io_with_limit(io_limit(), BRIEF_IO_WAIT, operation).await
}

async fn brief_io_with_limit<T: Send + 'static>(
    limit: Arc<tokio::sync::Semaphore>,
    wait: std::time::Duration,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    match tokio::time::timeout(wait, limit.acquire_owned()).await {
        Ok(Ok(permit)) => run_blocking(permit, operation).await,
        _ => Err(io_exhausted()),
    }
}

async fn bounded_io_with_limit<T: Send + 'static>(
    limit: Arc<tokio::sync::Semaphore>,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    // Waiting request futures otherwise form an unbounded queue even with a
    // bounded blocking worker pool. Admit immediately or let the caller retry.
    let permit = limit.try_acquire_owned().map_err(|_| io_exhausted())?;
    run_blocking(permit, operation).await
}

fn io_exhausted() -> (StatusCode, String) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Operator I/O capacity exhausted; retry later".to_owned(),
    )
}

/// Runs `operation` on a blocking thread and frees its slot when it ends.
async fn run_blocking<T: Send + 'static>(
    permit: tokio::sync::OwnedSemaphorePermit,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub(crate) fn extract_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("Authorization")?.to_str().ok()?;
    // RFC 7235: the auth scheme is case-insensitive. Accept any casing of
    // "Bearer " so valid clients never silently downgrade to anonymous.
    value.strip_prefix("Bearer ").or_else(|| {
        value
            .get(..7)
            .filter(|prefix| prefix.eq_ignore_ascii_case("bearer "))
            .map(|_| &value[7..])
    })
}

pub(crate) fn extract_vault_id(headers: &HeaderMap) -> Option<&str> {
    headers.get("X-CipherVault-Id")?.to_str().ok()
}

/// Constant-time service-token comparison: mismatched lengths and
/// mismatched contents both fail without early exit.
fn service_token_matches(provided: &str, expected: &str) -> bool {
    bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

pub(crate) fn require_control_auth(
    state: &OperatorState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    if let Ok(expected) = std::env::var("CIPHERVAULT_OPERATOR_SERVICE_TOKEN") {
        if !expected.is_empty()
            && headers
                .get("X-CipherVault-Service-Token")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|provided| service_token_matches(provided, &expected))
        {
            return Ok(());
        }
    }
    if !state.security.strict_auth && extract_token(headers).is_none() {
        // Kept as an explicit migration switch for existing operator-to-operator clients.
        // Production compose enables strict mode; local legacy callers can migrate separately.
        // Loud on purpose: this branch disables authentication entirely.
        eprintln!(
            "WARNING: non-strict control-plane bypass taken (no Authorization header); \
             set CIPHERVAULT_OPERATOR_STRICT_AUTH=true in any non-loopback deployment"
        );
        return Ok(());
    }
    let token = require_session(state, headers, true)?;
    let vault = extract_vault_id(headers).unwrap_or_default();
    if !state.session_has_permission(token, vault, crate::state::PERMISSION_FLEET_ADMIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "Fleet administrator capability required".into(),
        ));
    }
    Ok(())
}

fn require_service_token(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let expected = std::env::var("CIPHERVAULT_OPERATOR_SERVICE_TOKEN").map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Operator identity administration is not configured".into(),
        )
    })?;
    if expected.is_empty()
        || headers
            .get("X-CipherVault-Service-Token")
            .and_then(|value| value.to_str().ok())
            .is_none_or(|provided| !service_token_matches(provided, &expected))
    {
        return Err((StatusCode::UNAUTHORIZED, "Invalid service token".into()));
    }
    Ok(())
}

/// Fleet administrators may inspect all approvals; tenants see only their vault.
pub(crate) fn approval_scope(
    state: &OperatorState,
    headers: &HeaderMap,
    write: bool,
) -> Result<Option<String>, (StatusCode, String)> {
    if require_service_token(headers).is_ok()
        || (!state.security.strict_auth && extract_token(headers).is_none())
    {
        if require_service_token(headers).is_err() {
            // Non-strict anonymous bypass: fleet-wide approval scope with no authentication.
            eprintln!(
                "WARNING: non-strict approval-scope bypass taken (no Authorization header); \
                 set CIPHERVAULT_OPERATOR_STRICT_AUTH=true in any non-loopback deployment"
            );
        }
        return Ok(None);
    }
    let token = require_session(state, headers, write)?;
    let vault = extract_vault_id(headers).unwrap_or_default();
    if state.session_has_permission(token, vault, crate::state::PERMISSION_FLEET_ADMIN) {
        Ok(None)
    } else {
        Ok(Some(vault.to_ascii_lowercase()))
    }
}

fn enforce_approval_scope(scope: Option<&str>, vault: &str) -> Result<(), (StatusCode, String)> {
    if scope.is_some_and(|scope| !scope.eq_ignore_ascii_case(vault)) {
        return Err((
            StatusCode::FORBIDDEN,
            "Approval belongs to another vault".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct IdentityRequest {
    pub vault_id_hex: String,
    pub public_key_hex: String,
    #[serde(default = "default_identity_permissions")]
    pub permissions: u32,
    /// Optional control-plane account binding for this enrolled device.
    #[serde(default)]
    pub account_id: Option<String>,
    /// Optional account device ID. Must be supplied together with account_id.
    #[serde(default)]
    pub device_id_hex: Option<String>,
}

fn default_identity_permissions() -> u32 {
    crate::state::PERMISSION_VAULT_DEFAULT
}

/// Extracts the `X-CipherVault-Voucher` write voucher (JSON). Absent
/// headers yield `None` (rejected downstream only when policy requires
/// vouchers); present-but-unparseable headers are a 400.
pub(crate) fn extract_voucher(
    headers: &HeaderMap,
) -> Result<Option<WriteVoucher>, (StatusCode, String)> {
    let Some(raw) = headers.get("X-CipherVault-Voucher") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid voucher header encoding".into(),
        )
    })?;
    serde_json::from_str::<WriteVoucher>(text)
        .map(Some)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid voucher: {e}")))
}

/// Maps state-layer storage errors onto HTTP responses. The `_with_voucher`
/// state methods only produce `ServerError`, preserving each route's legacy
/// status for inner failures while adding 403/429 for voucher outcomes.
pub(crate) fn storage_error_response(error: StorageError) -> (StatusCode, String) {
    match error {
        StorageError::ServerError { status, message } => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            message,
        ),
        other => (StatusCode::BAD_REQUEST, other.to_string()),
    }
}

pub(crate) fn require_session<'a>(
    state: &OperatorState,
    headers: &'a HeaderMap,
    write: bool,
) -> Result<&'a str, (StatusCode, String)> {
    let token =
        extract_token(headers).ok_or((StatusCode::UNAUTHORIZED, "Missing bearer token".into()))?;
    if !write && token == "recovery_anonymous" {
        return Ok(token);
    }
    let permission = if write {
        crate::state::PERMISSION_WRITE
    } else {
        crate::state::PERMISSION_READ
    };
    require_vault_session(state, headers, permission)
}

/// Requires a live session for the vault named in `X-CipherVault-Id` that
/// holds `permission`. Unlike a [`require_session`] read, it never accepts
/// the anonymous recovery token.
pub(crate) fn require_vault_session<'a>(
    state: &OperatorState,
    headers: &'a HeaderMap,
    permission: u32,
) -> Result<&'a str, (StatusCode, String)> {
    let token =
        extract_token(headers).ok_or((StatusCode::UNAUTHORIZED, "Missing bearer token".into()))?;
    let vault_id = extract_vault_id(headers).ok_or((
        StatusCode::BAD_REQUEST,
        "Missing X-CipherVault-Id header".into(),
    ))?;
    if hex::decode(vault_id).map(|bytes| bytes.len()) != Ok(32) {
        return Err((
            StatusCode::BAD_REQUEST,
            "X-CipherVault-Id must be 32-byte hex".into(),
        ));
    }
    let valid = state.session_has_permission(token, vault_id, permission);
    if !valid {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid, expired, or out-of-scope session token".into(),
        ));
    }
    Ok(token)
}

pub async fn get_info(State(state): State<Arc<OperatorState>>) -> Json<OperatorInfo> {
    Json(build_operator_info(&state))
}

/// Builds the signed operator identity descriptor. Shared by the HTTP
/// `GET /v1/info` handler and the P2P `GetInfo` RPC so both transports
/// advertise byte-identical identities.
pub(crate) fn build_operator_info(state: &OperatorState) -> OperatorInfo {
    let pk_hex = hex::encode(state.signing_key.verifying_key().as_bytes());
    let mut info = OperatorInfo {
        operator_id: state.operator_id.clone(),
        operator_signing_pk_hex: pk_hex,
        supported_version: 1,
        retention_terms: "90-day immutable retention minimum".into(),
        identity_signature_hex: String::new(),
        identity_expires_at_utc: chrono::Utc::now().timestamp() as u64 + 86_400,
        binary_version: env!("CARGO_PKG_VERSION").to_string(),
        build_sha: option_env!("CIPHERVAULT_BUILD_SHA")
            .unwrap_or("unknown")
            .to_string(),
        operator_hybrid_signing_pk_hex: state.operator_hybrid_pk_hex(),
        operator_hybrid_key_signature_hex: String::new(),
        receipt_suite: state.receipt_suite.as_str().to_string(),
        // Unsigned and informational (see `OperatorInfo::features`). The
        // P2P GetInfo shares this descriptor; P2P clients fall back to v1
        // because their transport does not implement the v2 calls.
        features: vec![FEATURE_PUSH_V2.to_string()],
    };
    let signature = ciphervault_crypto::signatures::sign_with_domain(
        &state.signing_key,
        b"operator_identity",
        &info.identity_signing_bytes(),
    );
    info.identity_signature_hex = hex::encode(signature);
    let hybrid_key_signature = ciphervault_crypto::signatures::sign_with_domain(
        &state.signing_key,
        b"operator_hybrid_key",
        &info.hybrid_key_signing_bytes(),
    );
    info.operator_hybrid_key_signature_hex = hex::encode(hybrid_key_signature);
    info
}

pub async fn get_health(
    State(state): State<Arc<OperatorState>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let required = ["objects", "recovery", "leases"];
    let storage_ready = required
        .iter()
        .all(|name| state.data_dir.join(name).is_dir());
    let key_ready = state.data_dir.join("operator.key").is_file();
    let status = if storage_ready && key_ready {
        "ready"
    } else {
        "degraded"
    };
    let body = serde_json::json!({
        "status": status,
        "operator_id": state.operator_id,
        "storage_ready": storage_ready,
        "signing_key_present": key_ready,
        "checked_at_utc": chrono::Utc::now().to_rfc3339(),
    });
    if storage_ready && key_ready {
        Ok(Json(body))
    } else {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub async fn post_challenge(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, String)> {
    // Headers are accepted as a deployment-friendly fallback for clients that
    // cannot yet add the optional JSON fields. JSON values take precedence.
    let account_id = req.account_id.or_else(|| {
        headers
            .get("X-CipherVault-Account-Id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    });
    let device_id_hex = req.device_id_hex.or_else(|| {
        headers
            .get("X-CipherVault-Device-Id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    });
    let (challenge_id, nonce_hex, expires_at_utc) = state
        .issue_challenge_with_binding(
            &req.vault_id_hex,
            &req.public_key_hex,
            account_id.as_deref(),
            device_id_hex.as_deref(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(ChallengeResponse {
        challenge_id,
        nonce_hex,
        expires_at_utc,
        // Push v2: saves the client its `GET /v1/info` round trip. It is the
        // same public, signed descriptor `/v1/info` serves.
        operator_info: Some(build_operator_info(&state)),
    }))
}

pub async fn post_session(
    State(state): State<Arc<OperatorState>>,
    Json(req): Json<SessionRequest>,
) -> Result<Json<SessionResponse>, (StatusCode, String)> {
    match state.verify_and_create_session(
        &req.challenge_id,
        &req.public_key_hex,
        &req.signature_hex,
    ) {
        Ok(Some(token)) => Ok(Json(SessionResponse {
            token,
            expires_at_utc: chrono::Utc::now().timestamp() as u64 + 3600,
        })),
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            "Invalid challenge response or expired".into(),
        )),
        Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

pub async fn post_enroll_identity(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<IdentityRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_service_token(&headers)?;
    // Split enrollment from privilege grant: FLEET_ADMIN is stripped unless the
    // operator explicitly opts in with CIPHERVAULT_OPERATOR_ALLOW_FLEET_ADMIN_GRANT=1.
    // A service-token holder can always enroll devices, but cannot mint fleet
    // admins by default — not even for themselves.
    let admin_grant_allowed = matches!(
        std::env::var("CIPHERVAULT_OPERATOR_ALLOW_FLEET_ADMIN_GRANT")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let mut permissions = req.permissions;
    if !admin_grant_allowed && permissions & crate::state::PERMISSION_FLEET_ADMIN != 0 {
        permissions &= !crate::state::PERMISSION_FLEET_ADMIN;
        eprintln!(
            "WARNING: FLEET_ADMIN bit stripped from enrollment (vault {}, key {}...); \
             set CIPHERVAULT_OPERATOR_ALLOW_FLEET_ADMIN_GRANT=1 to grant fleet admin explicitly",
            req.vault_id_hex,
            req.public_key_hex.get(..8).unwrap_or("?"),
        );
    }
    state
        .enroll_identity_with_binding(
            &req.vault_id_hex,
            &req.public_key_hex,
            permissions,
            req.account_id.as_deref(),
            req.device_id_hex.as_deref(),
        )
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn post_revoke_identity(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<IdentityRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_service_token(&headers)?;
    match state.revoke_identity(&req.vault_id_hex, &req.public_key_hex) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((StatusCode::NOT_FOUND, "Identity is not enrolled".into())),
        Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

pub async fn get_enrolled_identities(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::state::EnrolledIdentity>>, (StatusCode, String)> {
    require_service_token(&headers)?;
    Ok(Json(state.list_enrolled_identities()))
}

#[derive(Debug, Deserialize)]
pub struct VoucherIssueRequest {
    pub holder_pk_hex: String,
    pub quota_bytes: u64,
    pub ttl_secs: u64,
}

/// Issues a self-signed write voucher (D4, barter model). Operator-admin
/// only: service-token auth like identity enrollment. No P2P equivalent —
/// issuance is local administration, not mesh traffic.
pub async fn post_issue_voucher(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<VoucherIssueRequest>,
) -> Result<Json<WriteVoucher>, (StatusCode, String)> {
    require_service_token(&headers)?;
    let voucher = state
        .issue_voucher(req.holder_pk_hex, req.quota_bytes, req.ttl_secs)
        .map_err(storage_error_response)?;
    Ok(Json(voucher))
}

pub async fn post_revoke_session(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let token = require_session(&state, &headers, true)?;
    match state.revoke_session(token) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((
            StatusCode::UNAUTHORIZED,
            "Session is no longer active".into(),
        )),
        Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

pub async fn put_object(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(cid): Path<String>,
    body: Bytes,
) -> Result<Response, (StatusCode, String)> {
    require_session(&state, &headers, true)?;
    let voucher = extract_voucher(&headers)?;

    bounded_io(move || state.put_object_with_voucher(&cid, &body, voucher.as_ref()))
        .await?
        .map_err(storage_error_response)?;
    Ok(StatusCode::OK.into_response())
}

/// Parses a 32-byte hex proof-of-storage nonce.
fn parse_pos_nonce(nonce_hex: &str) -> Result<[u8; 32], (StatusCode, String)> {
    let bytes = hex::decode(nonce_hex.trim()).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid hex in nonce: {}", e),
        )
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid challenge nonce length (expected 32 bytes)".into(),
        )
    })
}

/// Push v2 batch proof of storage: one signed proof-of-storage receipt per
/// held object (over the stored bytes and the caller's nonce), plus the CIDs
/// the operator does not hold. A push uses it twice: before uploading (dedup,
/// and the readback for objects already held) and, for new objects, after
/// every upload has finished (the readback). Either way the nonce reaches the
/// operator in a later request than the bytes, as with the v1 challenge.
///
/// One request can read back many objects, so it needs a vault session, reads
/// each object once, and covers at most [`MAX_POS_BATCH_BYTES`] of storage.
pub async fn post_objects_presence(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<PosBatchRequest>,
) -> Result<Json<PosBatchResponse>, (StatusCode, String)> {
    require_vault_session(&state, &headers, crate::state::PERMISSION_READ)?;
    if req.items.is_empty() || req.items.len() > MAX_POS_BATCH_ITEMS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Presence batch must hold 1-{MAX_POS_BATCH_ITEMS} items"),
        ));
    }
    let items = distinct_pos_items(req.items)?;
    bounded_io(move || prove_presence(&state, items, MAX_POS_BATCH_BYTES))
        .await?
        .map(Json)
}

/// A validated presence item: the CID as the caller wrote it, and its nonce.
type PosItem = (String, [u8; 32]);

/// Validates a presence batch and keeps one nonce per object, in the order
/// the objects first appear. For a repeated object the last nonce counts:
/// clients read one receipt per CID.
fn distinct_pos_items(items: Vec<PosBatchItem>) -> Result<Vec<PosItem>, (StatusCode, String)> {
    let mut positions: HashMap<[u8; 32], usize> = HashMap::with_capacity(items.len());
    let mut distinct: Vec<PosItem> = Vec::with_capacity(items.len());
    for item in items {
        let nonce = parse_pos_nonce(&item.nonce_hex)?;
        let cid = hex::decode(&item.cid_hex)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or((
                StatusCode::BAD_REQUEST,
                "Invalid CID in presence batch (must be 64 hex characters)".to_string(),
            ))?;
        match positions.entry(cid) {
            Entry::Occupied(position) => distinct[*position.get()] = (item.cid_hex, nonce),
            Entry::Vacant(position) => {
                position.insert(distinct.len());
                distinct.push((item.cid_hex, nonce));
            }
        }
    }
    Ok(distinct)
}

/// Proves every held object of a presence batch, or refuses the whole batch
/// with 413 before reading any object when they add up to more than
/// `max_bytes`. Objects this operator does not hold cost nothing.
fn prove_presence(
    state: &OperatorState,
    items: Vec<PosItem>,
    max_bytes: u64,
) -> Result<PosBatchResponse, (StatusCode, String)> {
    let mut stored_bytes = 0u64;
    for (cid, _) in &items {
        stored_bytes = stored_bytes.saturating_add(state.stored_object_size(cid).unwrap_or(0));
        if stored_bytes > max_bytes {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "Presence batch covers more than {max_bytes} stored bytes; send fewer objects per request"
                ),
            ));
        }
    }
    let mut receipts = Vec::new();
    let mut missing = Vec::new();
    for (cid, nonce) in items {
        match state.generate_pos_proof(&cid, &nonce) {
            Ok(receipt) => receipts.push(receipt),
            Err(e) if e == "Object not found" => missing.push(cid),
            Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
        }
    }
    Ok(PosBatchResponse { receipts, missing })
}

/// Push v2 ordered batch append: applies each record exactly as
/// `POST /v1/recovery/{locator}/records` would (same authorization, an
/// identical record is a no-op), keeps going past a rejected record like the
/// v1 client does for bootstrap records, then reports whether each submitted
/// record is in the log. Replaces one round trip per record plus the
/// separate discovery read.
pub async fn post_recovery_records_batch(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(locator): Path<String>,
    Json(req): Json<RecoveryBatchRequest>,
) -> Result<Json<RecoveryBatchResponse>, (StatusCode, String)> {
    let token =
        extract_token(&headers).ok_or((StatusCode::UNAUTHORIZED, "Missing bearer token".into()))?;
    require_session(&state, &headers, true)?;
    if req.records_hex.is_empty() || req.records_hex.len() > MAX_RECOVERY_BATCH_RECORDS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Recovery batch must hold 1-{MAX_RECOVERY_BATCH_RECORDS} records"),
        ));
    }
    let mut records = Vec::with_capacity(req.records_hex.len());
    for record_hex in &req.records_hex {
        records.push(hex::decode(record_hex).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Invalid hex in recovery record: {e}"),
            )
        })?);
    }
    let caller_pk = state.get_session_public_key(token);
    let voucher = extract_voucher(&headers)?;
    let response = bounded_io(move || {
        let results = records
            .iter()
            .map(|record| {
                match state.append_recovery_record_with_voucher(
                    &locator,
                    record,
                    caller_pk.as_ref(),
                    voucher.as_ref(),
                ) {
                    Ok(sequence) => RecoveryBatchResult {
                        sequence: Some(sequence),
                        error: None,
                    },
                    Err(e) => RecoveryBatchResult {
                        sequence: None,
                        error: Some(e.to_string()),
                    },
                }
            })
            .collect();
        let log = state.get_recovery_records(&locator);
        let present = records.iter().map(|record| log.contains(record)).collect();
        RecoveryBatchResponse { results, present }
    })
    .await?;
    Ok(Json(response))
}

pub async fn get_object(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(cid): Path<String>,
) -> Result<Bytes, (StatusCode, String)> {
    require_session(&state, &headers, false)?;

    let bytes = bounded_io(move || state.get_object(&cid))
        .await?
        .ok_or((StatusCode::NOT_FOUND, "Object not found".into()))?;
    Ok(Bytes::from(bytes))
}

pub async fn post_object_challenge(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(cid): Path<String>,
    Json(req): Json<ciphervault_storage::PosChallengeRequest>,
) -> Result<Json<ciphervault_storage::ProofOfStorageReceipt>, (StatusCode, String)> {
    require_session(&state, &headers, false)?;

    let nonce_bytes = hex::decode(&req.nonce_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid hex in nonce: {}", e),
        )
    })?;
    if nonce_bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid challenge nonce length (expected 32 bytes)".into(),
        ));
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&nonce_bytes);

    let receipt = brief_io(move || state.generate_pos_proof(&cid, &nonce))
        .await?
        .map_err(|e| {
            if e == "Object not found" {
                (StatusCode::NOT_FOUND, e)
            } else {
                (StatusCode::BAD_REQUEST, e)
            }
        })?;

    Ok(Json(receipt))
}

pub async fn post_lease(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(req): Json<LeaseRequest>,
) -> Result<Json<LeaseReceipt>, (StatusCode, String)> {
    require_session(&state, &headers, true)?;
    let voucher = extract_voucher(&headers)?;

    let vault_id_hex = extract_vault_id(&headers).map(str::to_owned);
    brief_io(move || {
        let receipt = state
            .create_lease_with_voucher(
                &req.closure_digest_hex,
                req.byte_count,
                req.term_days,
                voucher.as_ref(),
            )
            .map_err(storage_error_response)?;
        if let Some(vault_id_hex) = vault_id_hex {
            if let Err(err) = state.record_lease_owner(&receipt.lease_id, &vault_id_hex) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Lease ownership could not be persisted: {err}"),
                ));
            }
        }
        Ok(Json(receipt))
    })
    .await?
}

#[derive(Deserialize)]
pub struct ListLeasesQuery {
    limit: Option<String>,
}

/// Operator kill-switch for lease listing (abuse bounds): when
/// `CIPHERVAULT_DISABLE_LEASE_LIST` is 1/true/yes, both the HTTP
/// `GET /v1/leases` handler and the P2P `ListLeases` RPC fail closed
/// with 403 before touching auth, so a disabled endpoint costs no
/// session or crypto work under flood.
pub(crate) fn lease_list_disabled() -> bool {
    parse_disable_flag(&std::env::var("CIPHERVAULT_DISABLE_LEASE_LIST").unwrap_or_default())
}

fn parse_disable_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

/// Lists the calling vault's leases. Strict session auth (no anonymous
/// bypass): the vault comes from the validated session headers, never from
/// a caller-supplied filter, so vaults cannot enumerate each other.
pub async fn list_leases(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Query(query): Query<ListLeasesQuery>,
) -> Result<Json<ciphervault_storage::types::LeaseListResponse>, (StatusCode, String)> {
    if lease_list_disabled() {
        return Err((
            StatusCode::FORBIDDEN,
            "Lease listing is disabled on this operator".to_string(),
        ));
    }
    require_session(&state, &headers, true)?;
    let vault_id_hex = extract_vault_id(&headers)
        .ok_or((
            StatusCode::BAD_REQUEST,
            "Missing X-CipherVault-Id header".to_string(),
        ))?
        .to_owned();
    let limit: usize = match query.limit.as_deref() {
        None => 100,
        Some(raw) => raw.parse().unwrap_or(0),
    };
    if limit == 0 || limit > 1000 {
        return Err((
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 1000".to_string(),
        ));
    }
    let mut leases = brief_io(move || state.list_leases_for_vault(&vault_id_hex)).await?;
    let total = leases.len();
    leases.truncate(limit);
    Ok(Json(ciphervault_storage::types::LeaseListResponse {
        leases,
        total,
    }))
}

pub async fn post_renew_lease(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
    Json(req): Json<ciphervault_storage::types::LeaseRenewRequest>,
) -> Result<Json<LeaseReceipt>, (StatusCode, String)> {
    require_session(&state, &headers, true)?;
    let voucher = extract_voucher(&headers)?;

    let vault_id_hex = extract_vault_id(&headers).unwrap_or_default().to_owned();
    let receipt = brief_io(move || {
        state.renew_owned_lease_with_voucher(
            &lease_id,
            req.additional_days,
            req.byte_count,
            &vault_id_hex,
            voucher.as_ref(),
        )
    })
    .await?
    .map_err(storage_error_response)?;
    Ok(Json(receipt))
}

pub async fn post_recovery_record(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(locator): Path<String>,
    body: Bytes,
) -> Result<Json<AppendRecordResponse>, (StatusCode, String)> {
    let token =
        extract_token(&headers).ok_or((StatusCode::UNAUTHORIZED, "Missing bearer token".into()))?;
    require_session(&state, &headers, true)?;

    let caller_pk = state.get_session_public_key(token);
    let voucher = extract_voucher(&headers)?;
    let seq = bounded_io(move || {
        state.append_recovery_record_with_voucher(
            &locator,
            &body,
            caller_pk.as_ref(),
            voucher.as_ref(),
        )
    })
    .await?
    .map_err(storage_error_response)?;
    Ok(Json(AppendRecordResponse {
        sequence: seq,
        status: "appended".into(),
    }))
}

/// Apply a recovery-key-signed compaction commitment.
///
/// Intentionally anonymous at the transport layer: the commitment carries a
/// hybrid/Ed25519 signature from the vault's recovery authority, and that
/// signature is the authorization. Operators still rate-limit the recovery
/// tier and reject anything that does not verify or does not name records
/// already present in the log.
pub async fn post_recovery_compact(
    State(state): State<Arc<OperatorState>>,
    Path(locator): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (retained, bytes) = bounded_io(move || state.compact_recovery_log(&locator, &body))
        .await?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "retained": retained,
        "bytes": bytes,
    })))
}

/// Apply a recovery-key-signed expiry commitment. Returns the operator's
/// signed receipt as canonical CBOR.
pub async fn post_recovery_expire(
    State(state): State<Arc<OperatorState>>,
    Path(locator): Path<String>,
    body: Bytes,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let receipt = bounded_io(move || state.expire_recovery_records(&locator, &body))
        .await?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    ciphervault_format::to_canonical_cbor(&receipt)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Intentionally anonymous: the 32-byte locator is a KDF-derived capability
/// (`derive_recovery_locator`, 256-bit, unenumerable without the recovery
/// secret), and clean-machine recovery has no session by definition.
/// Clients select/verify heads against the recovery signing key. Do NOT add
/// session auth here without a recovery-bootstrap story.
#[derive(Deserialize)]
pub struct RecoveryQuery {
    #[serde(default)]
    cursor: u64,
}

pub async fn get_recovery_records(
    State(state): State<Arc<OperatorState>>,
    Path(locator): Path<String>,
    Query(query): Query<RecoveryQuery>,
) -> Result<Json<RecoveryRecordsResponse>, (StatusCode, String)> {
    let page = bounded_io(move || state.get_recovery_page(&locator, query.cursor))
        .await?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(RecoveryRecordsResponse {
        records_hex: page.records.into_iter().map(hex::encode).collect(),
        truncated: page.next_cursor.is_some(),
        next_cursor: page.next_cursor,
    }))
}

// -----------------------------------------------------------------------------
// Dynamic P2P Peer Gossip Handlers
// -----------------------------------------------------------------------------

pub async fn post_peer_announce(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(peer): Json<ciphervault_storage::PeerDescriptor>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    let count = state
        .register_peer(peer)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "status": "registered",
        "peer_count": count
    })))
}

/// Accepts one sealed chain-sync envelope over HTTP, feeds the operator's
/// chain replica, and relays it onto chain gossip when the swarm is up.
///
/// Public like `/v1/peers/announce`: envelopes self-authenticate (fleet
/// membership + device-key seal is verified in `admit_chain_envelope`), so
/// no service token is required. Gossip and HTTP enforce the same admission
/// rule. HTTP 200 always means "accepted into the replica" (including
/// `duplicate` and `stale`); 400 means the envelope failed admission and
/// 422 means consensus logic rejected it.
pub async fn post_chain_publish(
    State(state): State<Arc<OperatorState>>,
    Json(envelope): Json<ciphervault_chain::ChainSyncEnvelope>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    use crate::state::ChainAdmission;
    let (sender, msg) = match state.admit_chain_envelope(&envelope) {
        ChainAdmission::Admitted { sender, msg } => (sender, msg),
        ChainAdmission::Reject(reason) => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("chain envelope rejected: {reason}"),
            ));
        }
        ChainAdmission::Ignore => {
            return Err((
                StatusCode::BAD_REQUEST,
                "chain envelope not for this fleet".to_string(),
            ));
        }
    };
    let outcome = state.ingest_chain_msg(sender, msg);
    let (name, detail) = chain_outcome_json(&outcome).map_err(|reason| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("chain message rejected: {reason}"),
        )
    })?;
    let raw = serde_json::to_vec(&envelope)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let gossip_published = if let Some(handle) = state.swarm_handle() {
        handle.publish_chain(raw).await.is_ok()
    } else {
        false
    };
    Ok(Json(serde_json::json!({
        "status": "accepted",
        "outcome": name,
        "detail": detail,
        "gossip_published": gossip_published,
    })))
}

/// The name and detail a chain publish route reports for a consensus
/// outcome, shared by the v4 and v5 routes. `Err` carries the reason of a
/// rejection, which the routes answer with 422.
pub(crate) fn chain_outcome_json(
    outcome: &ciphervault_chain::sync::IngestOutcome,
) -> Result<(&'static str, serde_json::Value), String> {
    use ciphervault_chain::sync::IngestOutcome;
    Ok(match outcome {
        IngestOutcome::ProposalAccepted { height, hash } => (
            "proposal_accepted",
            serde_json::json!({ "height": height, "hash": hash }),
        ),
        IngestOutcome::VoteCollected {
            height,
            count,
            required,
        } => (
            "vote_collected",
            serde_json::json!({ "height": height, "count": count, "required": required }),
        ),
        IngestOutcome::Committed { height, hash } => (
            "committed",
            serde_json::json!({ "height": height, "hash": hash }),
        ),
        IngestOutcome::Duplicate => ("duplicate", serde_json::json!({})),
        IngestOutcome::Stale => ("stale", serde_json::json!({})),
        IngestOutcome::NeedCatchup { height, latest } => (
            "need_catchup",
            serde_json::json!({ "height": height, "latest": latest }),
        ),
        IngestOutcome::ForkRejected {
            height,
            existing,
            incoming,
        } => (
            "fork_rejected",
            serde_json::json!({ "height": height, "existing": existing, "incoming": incoming }),
        ),
        IngestOutcome::EquivocationDetected(equivocation) => (
            "equivocation_detected",
            serde_json::json!({ "evidence": format!("{equivocation:?}") }),
        ),
        IngestOutcome::Rejected(reason) => return Err(reason.clone()),
    })
}

pub async fn get_peers(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ciphervault_storage::PeerDescriptor>>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    let peers = state.get_active_peers();
    Ok(Json(peers))
}

/// Returns this node's own fresh signed peer descriptor. Public like
/// `/v1/info`: a descriptor carries only public identity plus a
/// same-second signature, and only the node itself can mint one (the
/// signing key never leaves the process). Fleet tooling and the chaos
/// drill fetch this from each node and POST it to every other node's
/// `/v1/peers/announce` to mesh routing tables; without meshing,
/// heartbeats from unknown senders are ignored and repair cannot push.
pub async fn get_self_peer(
    State(state): State<Arc<OperatorState>>,
) -> Json<ciphervault_storage::PeerDescriptor> {
    let endpoint = std::env::var("CIPHERVAULT_ADVERTISE_ENDPOINT")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8201".to_string());
    Json(ciphervault_storage::PeerDescriptor::new(
        state.operator_id.clone(),
        endpoint,
        &state.signing_key,
    ))
}

/// Live P2P identity for peering: this node's PeerId plus its listen
/// and AutoNAT-observed external addresses.
#[derive(Serialize)]
pub struct P2pInfoResponse {
    peer_id: String,
    listen_addrs: Vec<String>,
    external_addrs: Vec<String>,
}

/// Reports the live P2P identity. Public like `/v1/peers/self` — peering
/// data is meant to be shared with bootstrap partners. 503 when the
/// swarm is off (HTTP-only node).
pub async fn get_p2p_info(
    State(state): State<Arc<OperatorState>>,
) -> Result<Json<P2pInfoResponse>, (StatusCode, String)> {
    let Some(handle) = state.swarm_handle() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "P2P swarm is not enabled on this node".into(),
        ));
    };
    let to_strings =
        |addrs: Vec<libp2p::Multiaddr>| addrs.into_iter().map(|addr| addr.to_string()).collect();
    Ok(Json(P2pInfoResponse {
        peer_id: handle.peer_id.to_string(),
        listen_addrs: to_strings(handle.listeners().await.unwrap_or_default()),
        external_addrs: to_strings(handle.external_addrs().await.unwrap_or_default()),
    }))
}

/// Admits a new node into probation on a fleet-signed invite. Public by
/// design (like `/v1/peers/self`): the ticket is the authorization, so
/// no service token is required. Mapping: unconfigured join, forged /
/// expired / mismatched invites → 403; spent ticket → 409 (the joiner
/// needs a fresh ticket, not a retry); descriptor problems → 400.
pub async fn post_peer_join(
    State(state): State<Arc<OperatorState>>,
    Json(req): Json<JoinRequest>,
) -> Result<Json<JoinResponse>, (StatusCode, String)> {
    let count = state
        .join_with_invite(req.descriptor.clone(), &req.invite)
        .map_err(join_error_response)?;
    let status = if state.is_probationary(&req.descriptor.operator_id) {
        "probation"
    } else {
        "full"
    };
    Ok(Json(JoinResponse {
        status: status.to_string(),
        operator_id: req.descriptor.operator_id,
        peer_count: count,
    }))
}

fn join_error_response(error: String) -> (StatusCode, String) {
    if error.starts_with("Unable to persist") {
        (StatusCode::INTERNAL_SERVER_ERROR, error)
    } else if error == "Join invite was already spent" {
        (StatusCode::CONFLICT, error)
    } else if error == "Verified join is not configured on this node"
        || error == "Invite node key does not match the announced descriptor"
        || error.starts_with("Server returned error 403")
    {
        (StatusCode::FORBIDDEN, error)
    } else {
        (StatusCode::BAD_REQUEST, error)
    }
}

/// Re-presents a fresh self-signed descriptor for an already-known node
/// key. Public by design: the signature plus the stored key match prove
/// the presenter holds the node key. Unknown joiners → 404 (join first);
/// descriptor problems → 400.
pub async fn post_peer_join_refresh(
    State(state): State<Arc<OperatorState>>,
    Json(req): Json<JoinRefreshRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let status = state.refresh_peer_join(req.descriptor).map_err(|error| {
        if error.starts_with("Unable to persist") {
            (StatusCode::INTERNAL_SERVER_ERROR, error)
        } else if error.starts_with("Unknown joiner") {
            (StatusCode::NOT_FOUND, error)
        } else {
            (StatusCode::BAD_REQUEST, error)
        }
    })?;
    Ok(Json(serde_json::json!({
        "status": match status {
            crate::state::MembershipStatus::Full => "full",
            crate::state::MembershipStatus::Probation => "probation",
        },
    })))
}

/// Lists every active routing entry plus its membership standing.
/// Control-plane route: membership internals are fleet administration.
pub async fn get_peer_membership(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::state::MembershipView>>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    Ok(Json(state.membership_snapshot()))
}

/// Lists the ticket admission evidence log in admission order.
/// Control-plane route: admission evidence is fleet administration.
pub async fn get_peer_admissions(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::state::AdmissionRecord>>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    Ok(Json(state.admissions_snapshot()))
}

/// Inbound fleet-join request body: the candidate's self-signed descriptor
/// plus an optional contact string (free text, ≤140 chars).
#[derive(Debug, Deserialize)]
pub struct JoinRequestBody {
    pub descriptor: PeerDescriptor,
    #[serde(default)]
    pub contact: String,
}

/// Accepts a fleet-join request from a prospective operator. Public by
/// design, behind the global pre-auth rate limiter: the descriptor must
/// self-verify (same bar as announces/joins) or the request is refused.
/// Grants no trust — admission still requires the ticket/graduation flow.
/// One record per operator id; resubmits update in place.
pub async fn post_peer_join_request(
    State(state): State<Arc<OperatorState>>,
    Json(req): Json<JoinRequestBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let request_id = state
        .submit_join_request(&req.descriptor, &req.contact)
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    Ok(Json(serde_json::json!({
        "status": "pending",
        "request_id": request_id,
        "operator_id": req.descriptor.operator_id,
    })))
}

/// Decision body for resolving one inbound fleet-join request.
#[derive(Debug, Deserialize)]
pub struct JoinRequestDecision {
    pub decision: String,
}

/// Resolves one inbound fleet-join request: `approved` (hand the returned
/// node key to the offline `invite issue` ceremony, then give the ticket to
/// the joiner) or `rejected`. Control-plane route; pending entries only —
/// resolving a consumed entry is a 409, never a silent re-mint.
pub async fn post_peer_join_request_resolve(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
    Json(body): Json<JoinRequestDecision>,
) -> Result<Json<crate::state::JoinRequestRecord>, (StatusCode, String)> {
    // Control-plane route: deciding who may join is fleet administration.
    // (Without this, anyone could permanently lock a request id with a
    // hostile "rejected" — decisions are final by design.)
    require_control_auth(&state, &headers)?;
    let resolved = state
        .resolve_join_request(&request_id, &body.decision)
        .map_err(|error| {
            let status = if error == "join request not found" {
                StatusCode::NOT_FOUND
            } else if error.starts_with("join request already ") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, error)
        })?;
    Ok(Json(resolved))
}

/// Lists the inbound fleet-join request inbox, oldest first.
/// Control-plane route: who asked to join is fleet administration.
pub async fn get_peer_join_requests(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::state::JoinRequestRecord>>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    Ok(Json(state.list_join_requests()))
}

/// Admin graduation override: confers full membership immediately.
/// Control-plane route like `/v1/peers/announce`. Unknown ids → 404.
pub async fn post_peer_graduate(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(operator_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_control_auth(&state, &headers)?;
    let graduated = state.graduate_peer(&operator_id).map_err(|error| {
        if error.starts_with("Unable to persist") {
            (StatusCode::INTERNAL_SERVER_ERROR, error)
        } else {
            (StatusCode::BAD_REQUEST, error)
        }
    })?;
    if !graduated {
        return Err((StatusCode::NOT_FOUND, "Unknown operator id".to_string()));
    }
    Ok(Json(serde_json::json!({
        "status": "full",
        "operator_id": operator_id,
    })))
}

// -----------------------------------------------------------------------------
// Out-of-Band Cryptographic Approval Handlers
// -----------------------------------------------------------------------------

pub async fn post_approval_challenge(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(challenge): Json<ciphervault_recovery::ApprovalChallenge>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let scope = approval_scope(&state, &headers, true)?;
    enforce_approval_scope(scope.as_deref(), &challenge.vault_id_hex)?;
    let id = challenge.challenge_id.clone();
    state
        .register_approval_challenge(challenge)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "status": "challenge_created",
        "challenge_id": id
    })))
}

pub async fn get_pending_challenges(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ciphervault_recovery::ApprovalChallenge>>, (StatusCode, String)> {
    let scope = approval_scope(&state, &headers, false)?;
    let list = state
        .get_pending_challenges()
        .into_iter()
        .filter(|challenge| {
            scope
                .as_deref()
                .is_none_or(|scope| scope.eq_ignore_ascii_case(&challenge.vault_id_hex))
        })
        .collect();
    Ok(Json(list))
}

pub async fn get_challenge_status(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let scope = approval_scope(&state, &headers, false)?;
    match state.get_challenge_status(&id) {
        Some((challenge, receipts)) => {
            enforce_approval_scope(scope.as_deref(), &challenge.vault_id_hex)?;
            Ok(Json(serde_json::json!({
                "challenge": challenge,
                "receipts": receipts,
                "approved": !receipts.is_empty(),
                "receipt_count": receipts.len()
            })))
        }
        None => Err((StatusCode::NOT_FOUND, "Approval challenge not found".into())),
    }
}

pub async fn post_submit_approval(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(receipt): Json<ciphervault_recovery::SignedApprovalReceipt>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let scope = approval_scope(&state, &headers, true)?;
    let (challenge, _) = state
        .get_challenge_status(&receipt.challenge_id)
        .ok_or((StatusCode::NOT_FOUND, "Approval challenge not found".into()))?;
    enforce_approval_scope(scope.as_deref(), &challenge.vault_id_hex)?;
    let count = state
        .submit_approval_receipt(receipt)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "status": "receipt_accepted",
        "approval_count": count
    })))
}

/// Prometheus exposition for operator counters and latency histograms.
/// Loopback-only by default: non-loopback callers get 403 unless
/// CIPHERVAULT_METRICS_PUBLIC=1 explicitly opts the API port back in.
/// (The live server always provides ConnectInfo; a missing address only
/// happens in test harnesses, which are allowed through.)
pub async fn get_metrics(
    State(state): State<Arc<OperatorState>>,
    // axum 0.8: ConnectInfo is not an optional extractor; Extension is.
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let public = matches!(
        std::env::var("CIPHERVAULT_METRICS_PUBLIC")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    if !public && connect.is_some_and(|Extension(ConnectInfo(addr))| !addr.ip().is_loopback()) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"code": 403, "error": "metrics are loopback-only"})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn io_admission_rejects_saturation_and_recovers_after_completion() {
        let limit = Arc::new(tokio::sync::Semaphore::new(16));
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let mut operations = Vec::new();
        for index in 0..16 {
            let limit = limit.clone();
            let started = started_tx.clone();
            let release = release_rx.clone();
            operations.push(tokio::spawn(async move {
                bounded_io_with_limit(limit, move || {
                    started.send(()).unwrap();
                    // Dropping release_tx also unblocks workers on assertion
                    // failure, so a failed test cannot hang the runtime.
                    let _ = release.lock().unwrap().recv();
                    index
                })
                .await
            }));
        }
        for _ in 0..16 {
            tokio::time::timeout(std::time::Duration::from_secs(10), started_rx.recv())
                .await
                .expect("all admitted workers started")
                .expect("worker start sender remains alive");
        }
        let rejected_operation_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran = rejected_operation_ran.clone();
        let rejected = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            bounded_io_with_limit(limit.clone(), move || {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
        )
        .await
        .expect("saturation must return immediately")
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(rejected.1.contains("capacity exhausted"));
        assert!(!rejected_operation_ran.load(std::sync::atomic::Ordering::SeqCst));
        for _ in 0..16 {
            release_tx.send(()).unwrap();
        }
        for operation in operations {
            operation.await.unwrap().unwrap();
        }
        assert_eq!(limit.available_permits(), 16);
        assert_eq!(bounded_io_with_limit(limit, || 42).await.unwrap(), 42);
    }

    /// `GET /v1/peers/self` mints a fresh descriptor for this node's own
    /// identity: operator id matches, the signature verifies against the
    /// node's key, and the advertised endpoint honors
    /// `CIPHERVAULT_ADVERTISE_ENDPOINT` with a loopback default.
    #[test]
    fn service_token_comparison_has_no_early_accept() {
        assert!(service_token_matches("s3cret-token", "s3cret-token"));
        assert!(!service_token_matches("s3cret-token", "s3cret-t0ken"));
        assert!(!service_token_matches("s3cret-token", "s3cret-toke"));
        assert!(!service_token_matches("s3cret-toke", "s3cret-token"));
        assert!(!service_token_matches("", "s3cret-token"));
        assert!(!service_token_matches("s3cret-token", ""));
    }

    #[tokio::test]
    async fn self_peer_descriptor_is_fresh_and_self_signed() {
        let dir = std::env::temp_dir().join(format!("cv-selfpeer-{}", rand::random::<u128>()));
        let key = ciphervault_crypto::generate_signing_key();
        let expected_pk = hex::encode(key.verifying_key().as_bytes());
        let state = Arc::new(OperatorState::new("self-1".into(), dir.clone(), key));

        let Json(desc) = get_self_peer(State(state)).await;
        assert_eq!(desc.operator_id, "self-1");
        assert_eq!(desc.signing_pk_hex, expected_pk);
        assert_eq!(desc.endpoint, "http://127.0.0.1:8201");
        desc.verify().expect("self descriptor verifies");
        let now = chrono::Utc::now().timestamp() as u64;
        assert!(now.saturating_sub(desc.timestamp_utc) <= 5);

        std::env::set_var("CIPHERVAULT_ADVERTISE_ENDPOINT", "http://chaos-n3:8201");
        let key2 = ciphervault_crypto::generate_signing_key();
        let state2 = Arc::new(OperatorState::new("self-2".into(), dir.clone(), key2));
        let Json(desc2) = get_self_peer(State(state2)).await;
        assert_eq!(desc2.endpoint, "http://chaos-n3:8201");
        desc2.verify().expect("advertised descriptor verifies");
        std::env::remove_var("CIPHERVAULT_ADVERTISE_ENDPOINT");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// Proofs and lease calls queue for a slot instead of failing at once,
    /// but not for longer than the wait they are given.
    #[tokio::test]
    async fn brief_io_waits_for_a_slot_then_gives_up() {
        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let held = limit.clone().try_acquire_owned().unwrap();

        let refused =
            brief_io_with_limit(limit.clone(), std::time::Duration::from_millis(20), || ())
                .await
                .unwrap_err();
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);

        let queued = tokio::spawn(brief_io_with_limit(
            limit.clone(),
            std::time::Duration::from_secs(30),
            || 42,
        ));
        tokio::task::yield_now().await;
        assert!(!queued.is_finished());
        drop(held);
        assert_eq!(queued.await.unwrap().unwrap(), 42);
        assert_eq!(limit.available_permits(), 1);
    }

    /// One presence request can read many objects, so the anonymous recovery
    /// token is refused, a repeated object is read once, and a batch over the
    /// byte cap is refused before any object is read.
    #[tokio::test]
    async fn presence_batches_need_a_session_and_are_bounded() {
        let dir = std::env::temp_dir().join(format!("cv-presence-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new_with_security(
            "presence".into(),
            dir.clone(),
            ciphervault_crypto::generate_signing_key(),
            crate::state::OperatorSecurityConfig::legacy(),
        ));
        let cids: Vec<String> = [vec![1u8; 100], vec![2u8; 100]]
            .iter()
            .map(|bytes| {
                let cid = hex::encode(ciphervault_format::compute_digest(bytes));
                state.put_object(&cid, bytes).unwrap();
                cid
            })
            .collect();
        let absent = "e".repeat(64);
        let item = |cid: &str, nonce: u8| PosBatchItem {
            cid_hex: cid.to_string(),
            nonce_hex: hex::encode([nonce; 32]),
        };

        for vault in [None, Some("a".repeat(64))] {
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                axum::http::HeaderValue::from_static("Bearer recovery_anonymous"),
            );
            let expected = match &vault {
                Some(vault) => {
                    headers.insert(
                        "X-CipherVault-Id",
                        axum::http::HeaderValue::from_str(vault).unwrap(),
                    );
                    StatusCode::UNAUTHORIZED
                }
                None => StatusCode::BAD_REQUEST,
            };
            let refused = post_objects_presence(
                State(state.clone()),
                headers,
                Json(PosBatchRequest {
                    items: vec![item(&cids[0], 1)],
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(refused.0, expected);
        }

        let distinct = distinct_pos_items(vec![
            item(&cids[0], 1),
            item(&cids[1], 2),
            item(&cids[0].to_uppercase(), 3),
            item(&cids[0], 4),
            item(&absent, 5),
        ])
        .unwrap();
        assert_eq!(
            distinct,
            vec![
                (cids[0].clone(), [4u8; 32]),
                (cids[1].clone(), [2u8; 32]),
                (absent.clone(), [5u8; 32]),
            ]
        );
        for malformed in ["", "zz", &"a".repeat(62), &"g".repeat(64)] {
            let refused = distinct_pos_items(vec![item(malformed, 1)]).unwrap_err();
            assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        }

        let answer = prove_presence(&state, distinct.clone(), 200).unwrap();
        assert_eq!(answer.receipts.len(), 2);
        assert_eq!(answer.missing, vec![absent]);
        let refused = prove_presence(&state, distinct, 199).unwrap_err();
        assert_eq!(refused.0, StatusCode::PAYLOAD_TOO_LARGE);

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Highest-risk Unit 4 validation: `GET /v1/leases` never leaks
    /// across vaults. Vault A's session sees only A's leases; the same
    /// token under vault B's header, a missing token, and the anonymous
    /// recovery token are all rejected; the kill-switch fails closed.
    #[tokio::test]
    async fn lease_list_is_session_scoped_per_vault() {
        std::env::set_var("CIPHERVAULT_OPERATOR_STRICT_AUTH", "false");
        std::env::remove_var("CIPHERVAULT_DISABLE_LEASE_LIST");
        let dir = std::env::temp_dir().join(format!("cv-leaselistauth-{}", rand::random::<u128>()));
        let state = Arc::new(OperatorState::new(
            "lease-auth".into(),
            dir.clone(),
            ciphervault_crypto::generate_signing_key(),
        ));
        let vault_a = "a".repeat(64);
        let vault_b = "b".repeat(64);
        let device_key = ciphervault_crypto::generate_signing_key();
        let device_pk = hex::encode(device_key.verifying_key().as_bytes());
        let (challenge_id, nonce_hex, _) = state.issue_challenge(&vault_a, &device_pk).unwrap();
        let nonce = hex::decode(nonce_hex).unwrap();
        let signature = ciphervault_crypto::signatures::sign_with_domain(
            &device_key,
            b"operator_challenge",
            &nonce,
        );
        let token = state
            .verify_and_create_session(&challenge_id, &device_pk, &hex::encode(signature))
            .unwrap()
            .unwrap();

        let lease_a = state.create_lease(&"c".repeat(64), 100, 90).unwrap();
        let lease_b = state.create_lease(&"d".repeat(64), 200, 30).unwrap();
        state
            .record_lease_owner(&lease_a.lease_id, &vault_a)
            .unwrap();
        state
            .record_lease_owner(&lease_b.lease_id, &vault_b)
            .unwrap();

        let headers_for = |token: Option<&str>, vault: &str| {
            let mut headers = HeaderMap::new();
            if let Some(token) = token {
                headers.insert(
                    axum::http::header::AUTHORIZATION,
                    axum::http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
                );
            }
            headers.insert(
                "X-CipherVault-Id",
                axum::http::HeaderValue::from_str(vault).unwrap(),
            );
            headers
        };
        let query = || Query(ListLeasesQuery { limit: None });

        // Happy path: vault A sees only its own lease.
        let Json(listing) = list_leases(
            State(state.clone()),
            headers_for(Some(&token), &vault_a),
            query(),
        )
        .await
        .unwrap();
        assert_eq!(listing.total, 1);
        assert_eq!(listing.leases.len(), 1);
        assert_eq!(listing.leases[0].lease_id, lease_a.lease_id);

        // Cross-vault: A's token under B's header is rejected.
        let err = list_leases(
            State(state.clone()),
            headers_for(Some(&token), &vault_b),
            query(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        // Anonymous: missing token rejected.
        let err = list_leases(State(state.clone()), headers_for(None, &vault_a), query())
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        // Anonymous: recovery bypass token rejected (strict session auth).
        let err = list_leases(
            State(state.clone()),
            headers_for(Some("recovery_anonymous"), &vault_a),
            query(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        // Kill-switch fails closed before auth.
        std::env::set_var("CIPHERVAULT_DISABLE_LEASE_LIST", "true");
        let err = list_leases(
            State(state.clone()),
            headers_for(Some(&token), &vault_a),
            query(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        std::env::remove_var("CIPHERVAULT_DISABLE_LEASE_LIST");

        assert!(parse_disable_flag("1"));
        assert!(parse_disable_flag(" True "));
        assert!(parse_disable_flag("YES"));
        assert!(!parse_disable_flag(""));
        assert!(!parse_disable_flag("false"));
        assert!(!parse_disable_flag("0"));

        std::env::remove_var("CIPHERVAULT_OPERATOR_STRICT_AUTH");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn join_errors_map_to_status() {
        assert_eq!(
            join_error_response("Verified join is not configured on this node".into()).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            join_error_response("Server returned error 403: invite expired".into()).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            join_error_response("Invite node key does not match the announced descriptor".into()).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            join_error_response("Join invite was already spent".into()).0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            join_error_response("Invalid peer signature: bad hex".into()).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            join_error_response("Unable to persist peer membership: disk full".into()).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
