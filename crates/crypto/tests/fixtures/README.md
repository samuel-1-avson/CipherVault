# NIST ACVP known-answer fixtures

`pq_kat_kem_768.json` and `pq_kat_dsa_65.json` contain cases extracted without modification
from the NIST ACVP-Server `internalProjection.json` files at tag **v1.1.0.43**:

- `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
- `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
- `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json`
- `gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json`
- `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`

Each fixture's `source` block records the repository tag, the exact file paths and the
SHA-256 digest of every full source file. Hex strings are exactly as published by NIST; no
values were synthesized.

The DSA signing cases use the deterministic, external, pure interface (no pre-hash, no
external mu), which is the interface `ciphervault_crypto::pq` calls.
