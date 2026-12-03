#![no_main]

use ciphervault_crypto::pq::{HybridSigningKey, HybridVerificationKey};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static FIXTURE: (HybridVerificationKey, Vec<u8>, Vec<u8>) = {
        let signing_key = HybridSigningKey::from_seeds([0u8; 32], [0u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let signature = signing_key.sign(b"fuzz", b"message").expect("sign");
        (verifying_key, b"fuzz".to_vec(), signature)
    };
}

fuzz_target!(|data: &[u8]| {
    FIXTURE.with(|(verifying_key, context, signature)| {
        let _ = verifying_key.verify(context, b"message", data);
        let _ = verifying_key.verify(context, data, signature);
    });
});
