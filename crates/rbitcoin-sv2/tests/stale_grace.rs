/// One day. Either product rewritten as a sum or a quotient is a different bound.
#[test]
fn max_stale_grace_is_one_day() {
    assert_eq!(
        rbitcoin_sv2::MAX_STALE_GRACE,
        std::time::Duration::from_secs(86_400)
    );
}
