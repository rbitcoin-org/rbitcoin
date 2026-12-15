use rbitcoin_store::integrity::TipRevalidateLog;

/// Inclusive height count. `tip + lo` counts a different span.
#[test]
fn tip_log_pin_counts_the_inclusive_span() {
    assert_eq!(TipRevalidateLog::start(1, 5).count, 5);
    assert_eq!(TipRevalidateLog::start(0, 0).count, 1);
}
