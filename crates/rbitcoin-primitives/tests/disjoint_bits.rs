use rbitcoin_primitives::DisjointBits;

#[test]
fn place_above_adds_the_high_field() {
    assert_eq!(DisjointBits::place_above(0b0011, 0b0101, 4), 0b0101_0011);
}

#[test]
fn place_above_carries_when_the_low_field_uses_the_high_bits() {
    let overlapped = DisjointBits::place_above(0b1_0000, 0b0001, 4);
    assert_eq!(overlapped, 0b10_0000);
    assert_ne!(overlapped, 0b1_0000 | (0b0001 << 4));
}

#[test]
fn with_top_bit_keeps_a_nonzero_low_field() {
    assert_eq!(DisjointBits::with_top_bit(0), 1u64 << 63);
    assert_eq!(
        DisjointBits::with_top_bit((1u64 << 56) | 3),
        (1u64 << 63) | (1u64 << 56) | 3
    );
}
