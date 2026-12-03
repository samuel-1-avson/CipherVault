#![no_main]

use ciphervault_crypto::pq::{open_hybrid, HybridKemSecretKey};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static RECIPIENT: HybridKemSecretKey =
        HybridKemSecretKey::from_seeds([0u8; 32], [0u8; 64]);
}

fuzz_target!(|data: &[u8]| {
    RECIPIENT.with(|key| {
        let _ = open_hybrid(key, data);
    });
});
