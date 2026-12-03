#![no_main]

use ciphervault_crypto::RecoverySecret;
use ciphervault_recovery::OfflineRecoveryKit;
use libfuzzer_sys::fuzz_target;

thread_local! {
    static KIT: String = {
        let recovery = RecoverySecret::generate();
        OfflineRecoveryKit::create_with_version(&[0u8; 32], &recovery, Vec::new(), 1)
            .expect("kit")
            .format_printable()
    };
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = OfflineRecoveryKit::parse_from_printable(text);
    }
    // Seed mutations from the valid kit keep the parser in the interesting
    // region instead of spending the whole budget on random ASCII.
    KIT.with(|kit| {
        let mut bytes = kit.as_bytes().to_vec();
        let take = data.len().min(bytes.len());
        bytes[..take].copy_from_slice(&data[..take]);
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let _ = OfflineRecoveryKit::parse_from_printable(text);
        }
    });
});
