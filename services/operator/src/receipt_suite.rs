//! Receipt signature suite selection for operator-issued records.
//!
//! A CV-PQ-1 operator can sign leases, proof-of-storage receipts and vouchers
//! with its legacy Ed25519 identity (`legacy`, bare hex) or with its hybrid
//! Ed25519+ML-DSA-65 key (`hybrid`, `cvpq1:` blobs). Clients at 1.0.38 and
//! older cannot decode `cvpq1:`, so 1.0.39 defaults to `legacy` for the
//! operator rollout. 1.0.39 clients verify both tags (PR #99); flip to
//! `hybrid` once every client in the field can.

use std::env;

/// Environment variable that selects the suite: `legacy` or `hybrid`.
pub const RECEIPT_SUITE_ENV: &str = "CIPHERVAULT_RECEIPT_SUITE";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReceiptSuite {
    /// Bare Ed25519 signatures, readable by every released client.
    #[default]
    Legacy,
    /// `cvpq1:` Ed25519+ML-DSA-65 signatures.
    Hybrid,
}

impl ReceiptSuite {
    /// Parses an explicit value. `pq` and `ed25519` are accepted aliases so
    /// operator configs that already use those words keep working.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "legacy" | "ed25519" => Ok(Self::Legacy),
            "hybrid" | "pq" => Ok(Self::Hybrid),
            other => Err(format!(
                "unsupported {RECEIPT_SUITE_ENV} '{other}' (expected 'legacy' or 'hybrid')"
            )),
        }
    }

    /// Reads the suite from the environment. Unset or empty means `legacy`.
    pub fn from_env() -> Result<Self, String> {
        match env::var(RECEIPT_SUITE_ENV) {
            Ok(value) if !value.trim().is_empty() => Self::parse(&value),
            Ok(_) => Ok(Self::default()),
            Err(env::VarError::NotPresent) => Ok(Self::default()),
            Err(env::VarError::NotUnicode(_)) => {
                Err(format!("{RECEIPT_SUITE_ENV} must be valid UTF-8"))
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Hybrid => "hybrid",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_is_the_default() {
        assert_eq!(ReceiptSuite::default(), ReceiptSuite::Legacy);
    }

    #[test]
    fn parses_both_suites_and_aliases() {
        for value in ["legacy", "LEGACY", " ed25519 "] {
            assert_eq!(ReceiptSuite::parse(value), Ok(ReceiptSuite::Legacy));
        }
        for value in ["hybrid", "Hybrid", "pq"] {
            assert_eq!(ReceiptSuite::parse(value), Ok(ReceiptSuite::Hybrid));
        }
    }

    #[test]
    fn rejects_unknown_values() {
        let err = ReceiptSuite::parse("ml-dsa-44").unwrap_err();
        assert!(err.contains("CIPHERVAULT_RECEIPT_SUITE"));
        assert!(err.contains("legacy"));
    }

    #[test]
    fn as_str_round_trips() {
        assert_eq!(
            ReceiptSuite::parse(ReceiptSuite::Legacy.as_str()),
            Ok(ReceiptSuite::Legacy)
        );
        assert_eq!(
            ReceiptSuite::parse(ReceiptSuite::Hybrid.as_str()),
            Ok(ReceiptSuite::Hybrid)
        );
    }
}
