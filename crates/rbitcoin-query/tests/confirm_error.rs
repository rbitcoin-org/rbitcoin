use rbitcoin_consensus::ConsensusError;
use rbitcoin_query::ConfirmError;
use rbitcoin_store::StoreError;

#[test]
fn uring_session_fault_covers_leftover_and_submit() {
    for m in [
        "invariant: io_uring leftover cqe",
        "io_uring submit failed",
        "invariant: io_uring undrained",
    ] {
        let e = ConfirmError::Store(StoreError::Corrupt(m));
        assert!(e.is_uring_session_fault(), "{m}");
    }
    assert!(!ConfirmError::Store(StoreError::NotFound).is_uring_session_fault());
    assert!(!ConfirmError::Rules(ConsensusError::PrevoutSpent).is_uring_session_fault());
}

#[test]
fn archive_unresolved_parent_is_missing_prevout_not_corrupt() {
    let e = ConfirmError::from(StoreError::Corrupt(
        "archive: parent create_fk unresolved (contiguous batch required)",
    ));
    assert!(
        matches!(e, ConfirmError::Rules(ConsensusError::MissingPrevout)),
        "got {e:?}"
    );
    assert!(!e.to_string().contains("corrupt"));
}

#[test]
fn cancelled_stays_a_store_error() {
    let e = ConfirmError::from(StoreError::Cancelled("stop"));
    assert!(matches!(
        e,
        ConfirmError::Store(StoreError::Cancelled("stop"))
    ));
    assert!(e.is_cancelled());
    assert_eq!(e.to_string(), "store: cancelled: stop");
    assert!(matches!(e.into_pool(), ConsensusError::Cancelled));
}

/// `Error::source` and `rules` keep the inner consensus error. Returning
/// `None` from either arm loses the chain a caller matches.
#[test]
fn rules_error_exposes_the_consensus_source() {
    use std::error::Error;
    let inner = ConsensusError::PrevoutSpent;
    let e = ConfirmError::Rules(inner.clone());
    assert!(matches!(e.rules(), Some(ConsensusError::PrevoutSpent)));
    let src = e.source().expect("rules source");
    assert_eq!(src.to_string(), inner.to_string());
    let store = ConfirmError::Store(StoreError::NotFound);
    assert!(store.rules().is_none());
    assert!(store.source().is_some(), "store errors still chain");
}
