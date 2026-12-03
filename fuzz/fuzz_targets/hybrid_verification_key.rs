#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ciphervault_crypto::pq::HybridVerificationKey::from_bytes(data);
});
