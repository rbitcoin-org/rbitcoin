use rbitcoin_consensus::versionbits::{
    next_state, signals, Deployment, DeploymentStart, PeriodEnd, ThresholdState,
    VERSIONBITS_TOP_BITS,
};

/// Core `VersionBitsConditionChecker::Condition`: the bit counts only under
/// the BIP9 top bits, so a pre-BIP9 version with the bit set does not signal.
#[test]
fn a_bit_signals_only_under_the_top_bits() {
    let v = VERSIONBITS_TOP_BITS | (1 << 27);
    assert!(signals(v, 27));
    assert!(!signals(v, 26));
    assert!(!signals(VERSIONBITS_TOP_BITS, 27));
    assert!(!signals(0x6000_0000 | (1 << 27), 27));
    assert!(!signals(1 << 27, 27));
}

/// Core `GetStateFor`'s step at each boundary: the start and the timeout
/// compare `>=` against the period end's median time past, the count is
/// read before the timeout, `min_activation_height` compares against the
/// next block's height, and FAILED and ACTIVE are final.
#[test]
fn next_state_boundaries_follow_core() {
    use ThresholdState::{Active, Defined, Failed, LockedIn, Started};
    const START: i64 = 1_000;
    let dep = Deployment {
        bit: 28,
        start: DeploymentStart::Time(START),
        timeout: 2_000,
        min_activation_height: 288,
        period: 144,
        threshold: 108,
    };
    let end = |height: u32, median_time_past: i64, signals: u32| PeriodEnd {
        height,
        median_time_past,
        signals,
    };
    for (state, at, want, why) in [
        (Defined, end(143, 999, 144), Defined, "before the start"),
        (Defined, end(143, 1_000, 0), Started, "at the start"),
        (Started, end(287, 1_500, 107), Started, "one signal short"),
        (Started, end(287, 1_500, 108), LockedIn, "at the threshold"),
        (Started, end(287, 1_999, 0), Started, "before the timeout"),
        (Started, end(287, 2_000, 0), Failed, "at the timeout"),
        (Started, end(287, 2_000, 108), LockedIn, "count wins"),
        (LockedIn, end(286, 3_000, 0), LockedIn, "next below minimum"),
        (LockedIn, end(287, 3_000, 0), Active, "next at minimum"),
        (Failed, end(431, 1_500, 144), Failed, "FAILED is final"),
        (Active, end(431, 1_500, 0), Active, "ACTIVE is final"),
    ] {
        assert_eq!(next_state(&dep, START, state, &at), want, "{why}");
    }
}
