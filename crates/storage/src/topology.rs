//! Operator placement: latency tiers and failure domains.
//!
//! See `docs/LOW_LATENCY_DECISION.md`. Two questions decide whether an
//! operator can make CipherVault fast without weakening it:
//!
//! * **Read preference.** Which copy should satisfy a read first? Nearby
//!   tiers (`local`, `lan`, `regional`) are raced before the full fleet.
//! * **Durable quorum.** Which replicas count as *independent*? A loopback
//!   operator shares the client's own host, so it is a cache with a
//!   signature, not an independent replica. Two operators in one declared
//!   failure domain count once.
//!
//! The topology comes from `CIPHERVAULT_OPERATOR_REGIONS`, entries separated
//! by `;`:
//!
//! ```text
//! <label>[@<failure-domain>]=<endpoint>[,<endpoint>...]
//! ```
//!
//! `<label>` is a tier word (`local`/`loopback`, `lan`, `regional`/`region`/
//! `nearby`, `offsite`/`remote`/`wan`) or a free-form region name such as
//! `us-central1`. A tier word without `@domain` gives every endpoint its own
//! failure domain; a region name is itself the failure domain for all of its
//! endpoints. Endpoints absent from the variable keep the address-based
//! default (loopback is local, RFC 1918 is LAN, anything else is offsite).
//!
//! When the variable is unset the topology is *implicit*: reads still prefer
//! loopback and private addresses, and quorum accounting stays exactly as it
//! was (every verified operator counts). Placement rules only tighten when
//! the user declares a topology, so existing pushes cannot regress.

use std::collections::{HashMap, HashSet};

/// Environment variable carrying the declared operator topology.
pub const OPERATOR_REGIONS_ENV: &str = "CIPHERVAULT_OPERATOR_REGIONS";

/// Network distance class of an operator relative to this client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperatorTier {
    /// Same host as the client (loopback). Fast, but shares every failure
    /// the client has: never an independent replica.
    Local,
    /// Another machine on the client's private network.
    Lan,
    /// A nearby site, typically the closest cloud region or colo.
    Regional,
    /// The far public fleet.
    Offsite,
}

impl OperatorTier {
    fn from_label(label: &str) -> Option<Self> {
        match label {
            "local" | "loopback" => Some(Self::Local),
            "lan" => Some(Self::Lan),
            "regional" | "region" | "nearby" => Some(Self::Regional),
            "offsite" | "remote" | "wan" => Some(Self::Offsite),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Lan => "lan",
            Self::Regional => "regional",
            Self::Offsite => "offsite",
        }
    }

    /// Nearby tiers are raced before the full fleet on reads.
    pub fn is_read_preferred(self) -> bool {
        !matches!(self, Self::Offsite)
    }

    /// Only operators off the client's host can hold an independent copy.
    pub fn counts_toward_durable_quorum(self) -> bool {
        !matches!(self, Self::Local)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Placement {
    tier: OperatorTier,
    failure_domain: String,
}

/// Declared (or implicit) placement of every operator endpoint.
#[derive(Clone, Debug, Default)]
pub struct OperatorTopology {
    placements: HashMap<String, Placement>,
    explicit: bool,
}

fn normalize(endpoint: &str) -> String {
    endpoint.trim().trim_end_matches('/').to_string()
}

/// `host[:port]` of an endpoint, lowercased, used as the default failure
/// domain: two endpoints on one host and port are one operator.
fn authority(endpoint: &str) -> String {
    endpoint
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(endpoint)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn host(endpoint: &str) -> String {
    let authority = authority(endpoint);
    if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default().to_string()
    } else {
        authority.split(':').next().unwrap_or_default().to_string()
    }
}

/// Tier implied by the endpoint address alone.
pub fn address_tier(endpoint: &str) -> OperatorTier {
    let host = host(endpoint);
    if host == "localhost" {
        return OperatorTier::Local;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) if v4.is_loopback() => OperatorTier::Local,
        Ok(std::net::IpAddr::V4(v4)) if v4.is_private() => OperatorTier::Lan,
        Ok(std::net::IpAddr::V6(v6)) if v6.is_loopback() => OperatorTier::Local,
        _ => OperatorTier::Offsite,
    }
}

impl OperatorTopology {
    /// Reads `CIPHERVAULT_OPERATOR_REGIONS`; unset or empty is implicit.
    pub fn from_env() -> Self {
        std::env::var(OPERATOR_REGIONS_ENV)
            .map(|raw| Self::parse(&raw))
            .unwrap_or_default()
    }

    /// Parses the declared topology. Malformed entries are skipped; a value
    /// with no usable entry stays implicit.
    pub fn parse(raw: &str) -> Self {
        let mut placements = HashMap::new();
        for entry in raw.split(';') {
            let Some((label, endpoints)) = entry.split_once('=') else {
                continue;
            };
            let (label, domain) = match label.split_once('@') {
                Some((label, domain)) => (label, Some(domain.trim().to_ascii_lowercase())),
                None => (label, None),
            };
            let label = label.trim().to_ascii_lowercase();
            if label.is_empty() || domain.as_deref() == Some("") {
                continue;
            }
            let tier = OperatorTier::from_label(&label);
            for endpoint in endpoints
                .split([',', ' '])
                .map(normalize)
                .filter(|endpoint| !endpoint.is_empty())
            {
                let failure_domain = match (&domain, tier) {
                    (Some(domain), _) => domain.clone(),
                    // A tier word alone says nothing about shared failure:
                    // each endpoint stays its own domain.
                    (None, Some(_)) => authority(&endpoint),
                    // A region name is the shared failure domain.
                    (None, None) => label.clone(),
                };
                placements.insert(
                    endpoint.clone(),
                    Placement {
                        tier: tier.unwrap_or_else(|| address_tier(&endpoint)),
                        failure_domain,
                    },
                );
            }
        }
        let explicit = !placements.is_empty();
        Self {
            placements,
            explicit,
        }
    }

    /// True when the user declared a topology. Only then do placement rules
    /// constrain quorum accounting.
    pub fn is_explicit(&self) -> bool {
        self.explicit
    }

    pub fn tier(&self, endpoint: &str) -> OperatorTier {
        let endpoint = normalize(endpoint);
        self.placements
            .get(&endpoint)
            .map(|placement| placement.tier)
            .unwrap_or_else(|| address_tier(&endpoint))
    }

    pub fn failure_domain(&self, endpoint: &str) -> String {
        let endpoint = normalize(endpoint);
        self.placements
            .get(&endpoint)
            .map(|placement| placement.failure_domain.clone())
            .unwrap_or_else(|| authority(&endpoint))
    }

    pub fn is_read_preferred(&self, endpoint: &str) -> bool {
        self.tier(endpoint).is_read_preferred()
    }

    /// Independent replicas among verified endpoints. Implicit topologies
    /// keep the historical rule (each distinct verified operator counts).
    /// Declared topologies drop same-host operators and count each failure
    /// domain once.
    pub fn independent_replicas<'a>(&self, verified: impl IntoIterator<Item = &'a str>) -> usize {
        if !self.explicit {
            return verified
                .into_iter()
                .map(normalize)
                .collect::<HashSet<_>>()
                .len();
        }
        verified
            .into_iter()
            .filter(|endpoint| self.tier(endpoint).counts_toward_durable_quorum())
            .map(|endpoint| self.failure_domain(endpoint))
            .collect::<HashSet<_>>()
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_defaults_classify_loopback_private_and_public() {
        assert_eq!(address_tier("http://127.0.0.1:8201"), OperatorTier::Local);
        assert_eq!(address_tier("http://localhost:8201"), OperatorTier::Local);
        assert_eq!(address_tier("https://[::1]:8201/"), OperatorTier::Local);
        assert_eq!(address_tier("http://192.168.1.12:8201"), OperatorTier::Lan);
        assert_eq!(address_tier("http://10.0.0.5"), OperatorTier::Lan);
        assert_eq!(
            address_tier("https://op1.cipherv.online"),
            OperatorTier::Offsite
        );
        assert_eq!(
            address_tier("https://10.example.com:8201"),
            OperatorTier::Offsite
        );
    }

    #[test]
    fn implicit_topology_prefers_nearby_reads_and_counts_every_operator() {
        let topology = OperatorTopology::parse("");
        assert!(!topology.is_explicit());
        assert!(topology.is_read_preferred("http://127.0.0.1:8201"));
        assert!(topology.is_read_preferred("http://192.168.1.12:8201"));
        assert!(!topology.is_read_preferred("https://op1.cipherv.online"));
        // Historical rule: three loopback operators are three replicas, so
        // the local docker-compose fleet and drills keep working unchanged.
        assert_eq!(
            topology.independent_replicas([
                "http://127.0.0.1:8201",
                "http://127.0.0.1:8202",
                "http://127.0.0.1:8203/",
                "http://127.0.0.1:8203",
            ]),
            3
        );
    }

    #[test]
    fn tier_words_keep_existing_labels_working() {
        let topology = OperatorTopology::parse(
            "local=http://127.0.0.1:8201/;regional=https://near.example,https://near2.example;offsite=https://far.example",
        );
        assert!(topology.is_explicit());
        assert_eq!(topology.tier("http://127.0.0.1:8201"), OperatorTier::Local);
        assert_eq!(
            topology.tier("https://near2.example/"),
            OperatorTier::Regional
        );
        assert!(topology.is_read_preferred("https://near.example"));
        assert!(!topology.is_read_preferred("https://far.example"));
        // Tier words alone leave each endpoint in its own failure domain.
        assert_ne!(
            topology.failure_domain("https://near.example"),
            topology.failure_domain("https://near2.example")
        );
    }

    #[test]
    fn explicit_labels_override_address_defaults() {
        let topology = OperatorTopology::parse("offsite=http://192.168.1.12:8201");
        assert_eq!(
            topology.tier("http://192.168.1.12:8201"),
            OperatorTier::Offsite
        );
        assert!(!topology.is_read_preferred("http://192.168.1.12:8201"));
    }

    #[test]
    fn declared_topology_never_counts_the_clients_own_host() {
        let topology = OperatorTopology::parse(
            "local=http://127.0.0.1:8201;regional@zone-a=https://r1.example;offsite=https://op1.example",
        );
        assert_eq!(
            topology.independent_replicas([
                "http://127.0.0.1:8201",
                "https://r1.example",
                "https://op1.example",
            ]),
            2
        );
        assert_eq!(topology.independent_replicas(["http://127.0.0.1:8201"]), 0);
    }

    #[test]
    fn shared_failure_domains_count_once() {
        let topology = OperatorTopology::parse(
            "us-central1=https://op1.example,https://op2.example;us-east1=https://op3.example;regional@metro=https://r1.example,https://r2.example",
        );
        assert_eq!(
            topology.failure_domain("https://op1.example"),
            "us-central1"
        );
        assert_eq!(topology.tier("https://op1.example"), OperatorTier::Offsite);
        assert_eq!(topology.tier("https://r2.example"), OperatorTier::Regional);
        assert_eq!(
            topology.independent_replicas([
                "https://op1.example",
                "https://op2.example",
                "https://op3.example",
            ]),
            2
        );
        assert_eq!(
            topology.independent_replicas(["https://r1.example", "https://r2.example"]),
            1
        );
    }

    #[test]
    fn unlisted_endpoints_keep_their_own_domain_and_address_tier() {
        let topology = OperatorTopology::parse("regional@zone-a=https://r1.example");
        assert_eq!(topology.tier("https://op3.example"), OperatorTier::Offsite);
        assert_eq!(
            topology.independent_replicas(["https://r1.example", "https://op3.example"]),
            2
        );
        assert_eq!(topology.independent_replicas(["http://127.0.0.1:9000"]), 0);
    }

    #[test]
    fn malformed_entries_are_ignored() {
        let topology =
            OperatorTopology::parse("garbage;=https://x.example;regional@=https://y.example");
        assert!(!topology.is_explicit());
        assert_eq!(topology.tier("https://y.example"), OperatorTier::Offsite);
    }
}
