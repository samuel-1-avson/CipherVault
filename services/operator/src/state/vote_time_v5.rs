//! When an operator may endorse a v5 proposal's time (ADR-021).
//!
//! Every v5 signature is made at the block's own timestamp, the time the
//! proposer stamped. Nothing else bounds that time, so each voter checks
//! it against its own clock before it signs.

use ciphervault_chain::MAX_PROPOSAL_CLOCK_SKEW_MS;

/// Whether this operator may vote for a proposal stamped `block_ms`.
///
/// - `arrival_ms`: when this copy of the proposal reached the operator. For
///   a proposal kept while the replica was behind, that is when it was kept.
/// - `now_ms`: the operator's clock now.
/// - `endorsers`: distinct members other than this operator that have
///   already endorsed this proposal here, the proposer included.
/// - `members` and `quorum`: the active set's size and quorum.
pub(crate) fn vote_time_v5(
    block_ms: u64,
    arrival_ms: u64,
    now_ms: u64,
    endorsers: usize,
    members: usize,
    quorum: usize,
) -> Result<(), String> {
    const SKEW: u64 = MAX_PROPOSAL_CLOCK_SKEW_MS;
    // Ahead: nobody's endorsement makes a future time true. A later copy
    // can still get the vote once this clock catches up.
    if block_ms > now_ms.saturating_add(SKEW) {
        return Err(format!(
            "proposal time {block_ms} is more than {SKEW} ms ahead of this operator's clock ({now_ms})"
        ));
    }
    if block_ms.saturating_add(SKEW) >= arrival_ms {
        return Ok(());
    }
    // Late: f + 1 endorsers include at least one honest member that checked
    // the time against its own clock when the proposal reached it (§4).
    let tolerated = members.saturating_sub(quorum);
    if endorsers > tolerated {
        return Ok(());
    }
    Err(format!(
        "proposal time {block_ms} was more than {SKEW} ms old when it reached this operator \
         ({arrival_ms}); {endorsers} of the {} endorsements that vouch for a late proposal",
        tolerated + 1
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 10_000_000;
    const SKEW: u64 = MAX_PROPOSAL_CLOCK_SKEW_MS;

    #[test]
    fn a_proposal_within_the_skew_of_its_arrival_is_on_time() {
        for block_ms in [NOW - SKEW, NOW - 1, NOW, NOW + 1, NOW + SKEW] {
            assert_eq!(
                vote_time_v5(block_ms, NOW, NOW, 1, 4, 3),
                Ok(()),
                "{block_ms}"
            );
        }
    }

    #[test]
    fn a_proposal_too_far_ahead_of_the_clock_is_refused_whoever_endorsed_it() {
        let err = vote_time_v5(NOW + SKEW + 1, NOW, NOW, 3, 4, 3).unwrap_err();
        assert!(err.contains("ahead"), "{err}");
    }

    #[test]
    fn a_proposal_too_old_on_arrival_needs_one_more_endorser_than_the_set_tolerates() {
        let late = NOW - SKEW - 1;
        // Four members, quorum three: one faulty member is tolerated, so
        // two endorsers include an honest one that saw the proposal on time.
        let err = vote_time_v5(late, NOW, NOW, 1, 4, 3).unwrap_err();
        assert!(err.contains("old"), "{err}");
        assert_eq!(vote_time_v5(late, NOW, NOW, 2, 4, 3), Ok(()));
        // Seven members, quorum five: two tolerated, three endorsers needed.
        assert!(vote_time_v5(late, NOW, NOW, 2, 7, 5).is_err());
        assert_eq!(vote_time_v5(late, NOW, NOW, 3, 7, 5), Ok(()));
        // Three members, quorum three: the set tolerates no faulty member,
        // so the proposer's own endorsement is enough.
        assert_eq!(vote_time_v5(late, NOW, NOW, 1, 3, 3), Ok(()));
    }

    #[test]
    fn a_kept_proposal_is_judged_by_when_it_arrived() {
        let arrived = NOW - 10 * SKEW;
        let block_ms = arrived - 1_000;
        assert_eq!(vote_time_v5(block_ms, arrived, NOW, 1, 4, 3), Ok(()));
        assert!(vote_time_v5(block_ms, NOW, NOW, 1, 4, 3).is_err());
    }
}
