//! CipherChain v5 HTTP routes (CHAIN-06 slice B, ADR-019): transaction
//! intake for the operator producer, and the v5 counterpart of
//! `POST /v1/chain/publish`.

use crate::handlers::{chain_outcome_json, require_session};
use crate::state::{ChainAdmissionV5, ChainTxRejectV5};
use crate::OperatorState;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use ciphervault_chain::{ChainSyncEnvelopeV5, CommitmentTx};
use std::sync::Arc;

/// `POST /v1/chain/v5/tx`: queues one v5-signed vault transaction for this
/// operator's proposals. Needs a vault session with write permission: the
/// client signature only says who made the transaction, and anyone can make
/// a key. The pool limit counts against the session's device key.
pub async fn post_chain_tx_v5(
    State(state): State<Arc<OperatorState>>,
    headers: HeaderMap,
    Json(tx): Json<CommitmentTx>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let token = require_session(&state, &headers, true)?;
    let submitter = state
        .get_session_public_key(token)
        .map(hex::encode)
        .or_else(|| state.get_session_vault_id(token))
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "session has no device identity".to_string(),
        ))?;
    let worker = state.clone();
    let pending = tokio::task::spawn_blocking(move || worker.submit_chain_tx_v5(tx, &submitter))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(tx_reject_response)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "status": "queued", "pending": pending })),
    ))
}

fn tx_reject_response(reject: ChainTxRejectV5) -> (StatusCode, String) {
    match reject {
        ChainTxRejectV5::NoReplica => (
            StatusCode::SERVICE_UNAVAILABLE,
            "this operator has no complete v5 chain replica".to_string(),
        ),
        ChainTxRejectV5::NotValidator => (
            StatusCode::SERVICE_UNAVAILABLE,
            "this operator is not a v5 validator".to_string(),
        ),
        ChainTxRejectV5::Invalid(reason) => (
            StatusCode::BAD_REQUEST,
            format!("v5 transaction rejected: {reason}"),
        ),
        ChainTxRejectV5::Duplicate => (
            StatusCode::CONFLICT,
            "commitment already pending or anchored".to_string(),
        ),
        ChainTxRejectV5::PoolFull => (
            StatusCode::TOO_MANY_REQUESTS,
            "v5 transaction pool is full".to_string(),
        ),
        ChainTxRejectV5::SubmitterLimit => (
            StatusCode::TOO_MANY_REQUESTS,
            "too many pending v5 transactions from this device".to_string(),
        ),
    }
}

/// `POST /v1/chain/v5/publish`: takes one sealed v5 chain-sync envelope,
/// applies it to the v5 replica under the same admission as gossip, votes
/// on a pending proposal (ADR-018), and relays the envelope and the vote
/// when the swarm is up. Public like the v4 route: envelopes authenticate
/// themselves. 400 means admission failed, 422 that consensus rejected the
/// message, 200 that the replica took it.
pub async fn post_chain_publish_v5(
    State(state): State<Arc<OperatorState>>,
    Json(envelope): Json<ChainSyncEnvelopeV5>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (sender, msg) = match state.admit_chain_envelope_v5(&envelope) {
        ChainAdmissionV5::Admitted { sender, msg } => (sender, msg),
        ChainAdmissionV5::Reject(reason) => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("v5 chain envelope rejected: {reason}"),
            ));
        }
        ChainAdmissionV5::Ignore => {
            return Err((
                StatusCode::BAD_REQUEST,
                "v5 chain envelope not for this fleet".to_string(),
            ));
        }
    };
    // Same path as gossip: a new or repeated pending proposal gets a vote
    // if this operator has not endorsed it yet, and a proposal kept while
    // the replica was behind gets one once it can be checked (ADR-018).
    let worker = state.clone();
    let (outcome, votes) =
        tokio::task::spawn_blocking(move || worker.ingest_and_vote_chain_msg_v5(sender, msg))
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let verdict = chain_outcome_json(&outcome);
    let voted = !votes.is_empty();
    let mut gossip_published = false;
    if let Some(handle) = state.swarm_handle() {
        if verdict.is_ok() {
            let raw = serde_json::to_vec(&envelope)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            gossip_published = handle.publish_chain_v5(raw).await.is_ok();
        }
        // The votes are signed and locked, so they go out even when `msg`
        // itself is refused. A lost vote is re-sent by the producer until
        // the height is decided (ADR-019), so a failed publish is not fatal.
        for vote in votes {
            let Ok(raw) = serde_json::to_vec(&vote) else {
                continue;
            };
            if let Err(e) = handle.publish_chain_v5(raw).await {
                eprintln!("chain v5: vote publish failed: {e}");
            }
        }
    }
    let (name, detail) = verdict.map_err(|reason| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("v5 chain message rejected: {reason}"),
        )
    })?;
    Ok(Json(serde_json::json!({
        "status": "accepted",
        "outcome": name,
        "detail": detail,
        "voted": voted,
        "gossip_published": gossip_published,
    })))
}
