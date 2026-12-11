use rbitcoin_primitives::DisjointBits;

#[test]
fn place_above_carries_when_the_low_field_uses_the_high_bits() {
    let overlapped = DisjointBits::place_above(0b1_0000, 0b0001, 4);
    assert_eq!(overlapped, 0b10_0000);
    assert_ne!(overlapped, 0b1_0000 | (0b0001 << 4));
}
