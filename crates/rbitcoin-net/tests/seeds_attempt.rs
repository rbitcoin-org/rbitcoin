use std::time::{Duration, Instant};

/// Two minutes is still inside the ten-minute dial window. Ten minutes is not.
#[test]
fn attempt_two_minutes_ago_is_still_recent() {
    let now = Instant::now();
    let recent = now.checked_sub(Duration::from_secs(120)).unwrap();
    assert!(rbitcoin_net::seeds::attempt_is_recent(recent, now));
    let boundary = now.checked_sub(Duration::from_secs(10 * 60)).unwrap();
    assert!(!rbitcoin_net::seeds::attempt_is_recent(boundary, now));
}
