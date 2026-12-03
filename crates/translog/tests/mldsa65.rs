//! ML-DSA-65 log checkpoint signatures.

use ciphervault_translog::checkpoint::{open_checkpoint, open_checkpoint_hybrid, Checkpoint};
use ciphervault_translog::note::{
    Ed25519NoteSigner, Ed25519NoteVerifier, Note, NoteError, NoteSignature,
};
use ciphervault_translog::{
    CheckpointError, MlDsa65NoteSigner, MlDsa65NoteVerifier, SIG_TYPE_MLDSA65,
};
use ciphervault_translog::witness::{AddCheckpointRequest, WitnessError};

const ORIGIN: &str = "example.com/log";

fn keys() -> (
    Ed25519NoteSigner,
    Ed25519NoteVerifier,
    MlDsa65NoteSigner,
    MlDsa65NoteVerifier,
) {
    let ed = Ed25519NoteSigner::new(
        ORIGIN,
        ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]),
    )
    .unwrap();
    let ed_v = ed.verifier().unwrap();
    let pq = MlDsa65NoteSigner::from_seed(ORIGIN, &[0x22; 32]).unwrap();
    let pq_v = pq.verifier().unwrap();
    (ed, ed_v, pq, pq_v)
}

fn checkpoint() -> Checkpoint {
    Checkpoint::new(ORIGIN, 7, [0x33; 32]).unwrap()
}

#[test]
fn checkpoint_carries_both_signatures_and_both_verify() {
    let (ed, ed_v, pq, pq_v) = keys();
    let checkpoint = checkpoint();
    let note = checkpoint.sign_hybrid(&ed, &pq).unwrap();
    assert_eq!(note.signatures().len(), 2);
    assert_eq!(pq.verifier_key().unwrap().sig_type(), SIG_TYPE_MLDSA65);

    let encoded = note.encode().unwrap();
    let opened = open_checkpoint_hybrid(encoded.as_bytes(), ORIGIN, &ed_v, &pq_v, &[]).unwrap();
    assert_eq!(opened.checkpoint(), &checkpoint);
    assert!(opened.cosignatures().is_empty());

    // Legacy Ed25519-only verification ignores the unknown PQ line.
    let legacy = open_checkpoint(encoded.as_bytes(), ORIGIN, &ed_v, &[]).unwrap();
    assert_eq!(legacy.checkpoint(), &checkpoint);
}

#[test]
fn hybrid_verification_requires_the_pq_signature() {
    let (ed, ed_v, pq, pq_v) = keys();
    let checkpoint = checkpoint();

    let ed_only = checkpoint.sign(&ed).unwrap().encode().unwrap();
    assert!(matches!(
        open_checkpoint_hybrid(ed_only.as_bytes(), ORIGIN, &ed_v, &pq_v, &[]),
        Err(CheckpointError::MissingPqLogSignature)
    ));

    let hybrid = checkpoint.sign_hybrid(&ed, &pq).unwrap().encode().unwrap();
    let other_pq = MlDsa65NoteSigner::from_seed(ORIGIN, &[0x44; 32]).unwrap();
    assert!(matches!(
        open_checkpoint_hybrid(
            hybrid.as_bytes(),
            ORIGIN,
            &ed_v,
            &other_pq.verifier().unwrap(),
            &[]
        ),
        Err(CheckpointError::MissingPqLogSignature)
    ));
}

#[test]
fn tampered_text_or_pq_signature_is_rejected() {
    let (ed, ed_v, pq, pq_v) = keys();
    let checkpoint = checkpoint();
    let note = checkpoint.sign_hybrid(&ed, &pq).unwrap();

    // Rebuild the same text with a different tree size; both signatures
    // were made over the original text.
    let tampered_text = Checkpoint::new(ORIGIN, 8, [0x33; 32]).unwrap().to_text();
    let mut tampered = Note::new(tampered_text).unwrap();
    for signature in note.signatures() {
        tampered.add_signature(signature.clone()).unwrap();
    }
    assert!(open_checkpoint_hybrid(
        tampered.encode().unwrap().as_bytes(),
        ORIGIN,
        &ed_v,
        &pq_v,
        &[]
    )
    .is_err());

    // Flip one byte in the PQ signature line only. The Ed25519 line stays
    // valid, so rejection must come from the PQ verifier.
    let mut bad_pq = note.signatures().to_vec();
    let mut signature = bad_pq[1].signature().to_vec();
    signature[0] ^= 0xff;
    bad_pq[1] = NoteSignature::new(
        bad_pq[1].name(),
        bad_pq[1].key_id(),
        signature,
    )
    .unwrap();
    let mut bad = Note::new(note.text()).unwrap();
    for signature in bad_pq {
        bad.add_signature(signature).unwrap();
    }
    assert!(matches!(
        open_checkpoint_hybrid(bad.encode().unwrap().as_bytes(), ORIGIN, &ed_v, &pq_v, &[]),
        Err(CheckpointError::Note(NoteError::InvalidSignature { .. }))
    ));
}

#[test]
fn pq_verifier_key_round_trips() {
    let (_, _, pq, pq_v) = keys();
    let vkey = pq.verifier_key().unwrap();
    assert_eq!(vkey.sig_type(), SIG_TYPE_MLDSA65);
    assert!(vkey.public_key().starts_with(b"ciphervault/mldsa65-note-v1"));
    let parsed = MlDsa65NoteVerifier::from_vkey(&vkey.to_string()).unwrap();
    assert_eq!(parsed, pq_v);
}

#[test]
fn witness_hybrid_verification_requires_both_log_signatures() {
    let (ed, ed_v, pq, pq_v) = keys();
    let checkpoint = checkpoint();
    let hybrid = checkpoint
        .sign_hybrid(&ed, &pq)
        .unwrap()
        .encode()
        .unwrap();
    let body = AddCheckpointRequest::encode(0, &[], hybrid.as_bytes());
    let request = AddCheckpointRequest::parse(&body).unwrap();
    let accepted = request.verify_hybrid(&ed_v, &pq_v, None).unwrap();
    assert_eq!(accepted.log_signatures().len(), 2);

    let ed_only = checkpoint.sign(&ed).unwrap().encode().unwrap();
    let body = AddCheckpointRequest::encode(0, &[], ed_only.as_bytes());
    let request = AddCheckpointRequest::parse(&body).unwrap();
    assert!(matches!(
        request.verify_hybrid(&ed_v, &pq_v, None),
        Err(WitnessError::Forbidden)
    ));
    // The legacy verifier still accepts the Ed25519-only checkpoint.
    request.verify(&ed_v, None).unwrap();
}
