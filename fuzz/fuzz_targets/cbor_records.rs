#![no_main]

use ciphervault_format::{from_canonical_cbor, GenesisRecord, SnapshotManifest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = from_canonical_cbor::<GenesisRecord>(data);
    let _ = from_canonical_cbor::<SnapshotManifest>(data);
});
