//! ML-DSA-65 checkpoint note signatures.
//!
//! C2SP `signed-note` assigns type `0x06` to *timestamped ML-DSA-44
//! cosignatures*, not to plain ML-DSA-65 note signatures. This module uses
//! the spec's unassigned-type extension instead: signature type `0xff`,
//! with the public-key material prefixed by [`MLDSA65_TYPE_ID`]. The key ID
//! is therefore
//!
//! ```text
//! SHA-256(name || 0x0A || 0xff || MLDSA65_TYPE_ID || 1952-byte ML-DSA-65 pk)[:4]
//! ```
//!
//! The signature is pure FIPS 204 ML-DSA-65 over the note text with an empty
//! context string, encoded as the fixed 3,309-byte signature. The Ed25519
//! signature remains on the same note, so a checkpoint is accepted only when
//! both the classical and post-quantum log keys verify.

use std::fmt;

use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Seed, Signature, Signer as _, SigningKey, VerifyingKey,
};
use zeroize::Zeroize as _;

use crate::note::{key_id, KeyError, NoteError, NoteSigner, NoteVerifier, VerifierKey};

/// Signature type byte: C2SP's "unassigned type" escape hatch.
pub const SIG_TYPE_MLDSA65: u8 = 0xff;

/// Longer identifier that follows the `0xff` type byte, as the C2SP
/// signed-note spec recommends for unassigned algorithms.
pub const MLDSA65_TYPE_ID: &[u8] = b"ciphervault/mldsa65-note-v1";

/// Length of an encoded ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// Length of an encoded ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Length of an ML-DSA-65 private-key seed.
pub const MLDSA65_SEED_LEN: usize = 32;

fn public_key_material(public_key: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(MLDSA65_TYPE_ID.len() + public_key.len());
    material.extend_from_slice(MLDSA65_TYPE_ID);
    material.extend_from_slice(public_key);
    material
}

/// Verifies plain ML-DSA-65 note signatures.
#[derive(Clone)]
pub struct MlDsa65NoteVerifier {
    name: String,
    key_id: u32,
    public_key: Vec<u8>,
    key: VerifyingKey<MlDsa65>,
}

impl MlDsa65NoteVerifier {
    /// A verifier for `name` with the 1,952-byte ML-DSA-65 public key.
    pub fn new(name: impl Into<String>, public_key: &[u8]) -> Result<Self, KeyError> {
        let name = name.into();
        if !crate::encoding::is_valid_key_name(&name) {
            return Err(KeyError::InvalidName);
        }
        if public_key.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(KeyError::InvalidPublicKey);
        }
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
            .map_err(|_| KeyError::InvalidPublicKey)?;
        let key = VerifyingKey::<MlDsa65>::decode(&encoded);
        let material = public_key_material(public_key);
        Ok(Self {
            key_id: key_id(&name, SIG_TYPE_MLDSA65, &material),
            name,
            public_key: public_key.to_vec(),
            key,
        })
    }

    /// A verifier from a type-`0xff` verifier key.
    pub fn from_vkey(vkey: &str) -> Result<Self, KeyError> {
        Self::from_verifier_key(&VerifierKey::parse(vkey)?)
    }

    /// A verifier from a parsed verifier key.
    pub fn from_verifier_key(vkey: &VerifierKey) -> Result<Self, KeyError> {
        if vkey.sig_type() != SIG_TYPE_MLDSA65 {
            return Err(KeyError::UnsupportedType(vkey.sig_type()));
        }
        let public_key = vkey
            .public_key()
            .strip_prefix(MLDSA65_TYPE_ID)
            .ok_or(KeyError::InvalidPublicKey)?;
        Self::new(vkey.name(), public_key)
    }

    /// The key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key ID.
    pub fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The bare 1,952-byte ML-DSA-65 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The C2SP verifier key, including the `0xff` type byte and identifier.
    pub fn verifier_key(&self) -> Result<VerifierKey, KeyError> {
        VerifierKey::new(
            self.name.clone(),
            SIG_TYPE_MLDSA65,
            public_key_material(&self.public_key),
        )
    }
}

impl NoteVerifier for MlDsa65NoteVerifier {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.key_id
    }

    fn verify(&self, text: &[u8], signature: &[u8]) -> bool {
        if signature.len() != MLDSA65_SIGNATURE_LEN {
            return false;
        }
        let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        self.key.verify_with_context(text, &[], &signature)
    }
}

impl PartialEq for MlDsa65NoteVerifier {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.public_key == other.public_key
    }
}

impl Eq for MlDsa65NoteVerifier {}

impl fmt::Debug for MlDsa65NoteVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65NoteVerifier")
            .field("name", &self.name)
            .field("key_id", &format_args!("{:08x}", self.key_id))
            .finish_non_exhaustive()
    }
}

/// Signs notes with ML-DSA-65, for example a log additionally signing its
/// checkpoints alongside Ed25519.
pub struct MlDsa65NoteSigner {
    name: String,
    key_id: u32,
    key: SigningKey<MlDsa65>,
    public_key: Vec<u8>,
}

impl MlDsa65NoteSigner {
    /// A signer for `name` from the 32-byte FIPS 204 seed.
    pub fn from_seed(
        name: impl Into<String>,
        seed: &[u8; MLDSA65_SEED_LEN],
    ) -> Result<Self, KeyError> {
        let name = name.into();
        if !crate::encoding::is_valid_key_name(&name) {
            return Err(KeyError::InvalidName);
        }
        let mut xi = Seed::default();
        xi.copy_from_slice(seed);
        let key = SigningKey::<MlDsa65>::from_seed(&xi);
        xi.zeroize();
        let public_key = AsRef::<VerifyingKey<MlDsa65>>::as_ref(&key)
            .encode()
            .to_vec();
        let material = public_key_material(&public_key);
        Ok(Self {
            key_id: key_id(&name, SIG_TYPE_MLDSA65, &material),
            name,
            key,
            public_key,
        })
    }

    /// The key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key ID.
    pub fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The bare 1,952-byte ML-DSA-65 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The matching verifier.
    pub fn verifier(&self) -> Result<MlDsa65NoteVerifier, KeyError> {
        MlDsa65NoteVerifier::new(self.name.clone(), &self.public_key)
    }

    /// The C2SP verifier key, including the `0xff` type byte and identifier.
    pub fn verifier_key(&self) -> Result<VerifierKey, KeyError> {
        VerifierKey::new(
            self.name.clone(),
            SIG_TYPE_MLDSA65,
            public_key_material(&self.public_key),
        )
    }

    /// Signs `text` and returns the bare 3,309-byte signature.
    pub fn sign_text(&self, text: &[u8]) -> Result<Vec<u8>, NoteError> {
        let signature = self
            .key
            .try_sign(text)
            .map_err(|_| NoteError::SigningFailed)?;
        Ok(signature.encode().to_vec())
    }
}

impl NoteSigner for MlDsa65NoteSigner {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.key_id
    }

    fn sign(&self, text: &[u8]) -> Result<Vec<u8>, NoteError> {
        self.sign_text(text)
    }
}

impl fmt::Debug for MlDsa65NoteSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65NoteSigner")
            .field("name", &self.name)
            .field("key_id", &format_args!("{:08x}", self.key_id))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{Note, NoteSignature, VerifierKey};

    fn signer() -> MlDsa65NoteSigner {
        MlDsa65NoteSigner::from_seed("example.com/log", &[0x42; MLDSA65_SEED_LEN]).unwrap()
    }

    #[test]
    fn note_signature_round_trip_and_verifier_key() {
        let signer = signer();
        let verifier = signer.verifier().unwrap();
        assert_eq!(signer.key_id(), verifier.key_id());

        let vkey = signer.verifier_key().unwrap();
        assert_eq!(vkey.sig_type(), SIG_TYPE_MLDSA65);
        assert!(vkey.public_key().starts_with(MLDSA65_TYPE_ID));
        let parsed = VerifierKey::parse(&vkey.to_string()).unwrap();
        let from_vkey = MlDsa65NoteVerifier::from_verifier_key(&parsed).unwrap();
        assert_eq!(from_vkey, verifier);

        let mut note = Note::new("example.com/log\n1\nroot\n").unwrap();
        note.sign(&signer).unwrap();
        let encoded = note.encode().unwrap();
        let parsed = Note::parse(encoded.as_bytes()).unwrap();
        let verified = parsed.verify(&[&verifier as &dyn NoteVerifier]).unwrap();
        assert_eq!(verified.verified().len(), 1);
        assert_eq!(verified.verified()[0].key_id(), signer.key_id());
    }

    #[test]
    fn wrong_material_prefix_and_tampered_signature_fail_closed() {
        let signer = signer();
        let verifier = signer.verifier().unwrap();
        let mut note = Note::new("example.com/log\n1\nroot\n").unwrap();
        note.sign(&signer).unwrap();

        let mut bad = note.signatures()[0].clone();
        let mut sig = bad.signature().to_vec();
        sig[0] ^= 0xff;
        bad = NoteSignature::new(bad.name(), bad.key_id(), sig).unwrap();
        assert!(!verifier.verify(note.text().as_bytes(), bad.signature()));

        let material = public_key_material(signer.public_key());
        let mut wrong = material.clone();
        wrong[0] ^= 0x01;
        let vkey = VerifierKey::new("example.com/log", SIG_TYPE_MLDSA65, wrong).unwrap();
        assert!(MlDsa65NoteVerifier::from_verifier_key(&vkey).is_err());

        let wrong_type = VerifierKey::new(
            "example.com/log",
            0x07,
            public_key_material(signer.public_key()),
        )
        .unwrap();
        assert!(MlDsa65NoteVerifier::from_verifier_key(&wrong_type).is_err());
    }
}
