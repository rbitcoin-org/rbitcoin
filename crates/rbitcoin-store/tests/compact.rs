use rbitcoin_store::compact::*;

#[test]
fn amount_exp_mantissa_strips_trailing_tens() {
    assert_eq!(amount_exp_mantissa(0), (0, 0));
    assert_eq!(amount_exp_mantissa(546), (0, 546));
    assert_eq!(amount_exp_mantissa(1_000), (3, 1));
    assert_eq!(amount_exp_mantissa(100_000_000), (8, 1));
    assert_eq!(amount_exp_mantissa(5_000_000_000), (9, 5));
    assert_eq!(amount_exp_mantissa(10_000_000_000), (9, 10));
    assert_eq!(amount_exp_mantissa(330), (1, 33));
    assert_eq!(amount_exp_mantissa(1_250_000_000), (7, 125));
    assert_eq!(amount_exp_mantissa(2_500_000_000), (8, 25));
    for sats in [
        0u64,
        330,
        546,
        1_000,
        1_250_000_000,
        2_500_000_000,
        5_000_000_000,
    ] {
        let (e, m) = amount_exp_mantissa(sats);
        assert_eq!(scale_amount_exp(e, m).unwrap(), sats, "{sats}");
    }
    assert_eq!(scale_amount_exp(8, 1).unwrap(), 100_000_000);
    for e in 0..=AMOUNT_EXP_MAX {
        assert_eq!(
            scale_amount_exp(e, 1).unwrap(),
            10u64.pow(u32::from(e)),
            "{e}"
        );
    }
    assert!(scale_amount_exp(9, u64::MAX).is_err());
    assert!(scale_amount_exp(10, 1).is_err());
    assert!(scale_amount_exp(1, 10).is_err());
    assert!(scale_amount_exp(3, 0).is_err());
    assert_eq!(scale_amount_exp(0, 0).unwrap(), 0);
}

/// Neighborhood of `decode_output_amount`'s i64 satoshi cap.
#[test]
fn decode_output_amount_i64_max_cell() {
    let mut buf = Vec::new();
    rbitcoin_primitives::write_uleb128(&mut buf, i64::MAX as u64);
    let (v, n) = decode_output_amount(0, &buf).unwrap();
    assert_eq!(v, i64::MAX as u64);
    assert_eq!(n, buf.len());
    buf.clear();
    rbitcoin_primitives::write_uleb128(&mut buf, (i64::MAX as u64) + 1);
    assert!(decode_output_amount(0, &buf).is_err());
}

/// Neighborhood of v17 hash160 / hash256 payload length cells.
#[test]
fn decode_script_kind_v17_hash_payload_bounds() {
    let h160 = [0x11u8; 20];
    let (script, n) = decode_script_kind_v17(SCRIPT_KIND_V17_P2PKH, &h160).unwrap();
    assert_eq!(n, 20);
    assert_eq!(script.len(), 25);
    assert!(decode_script_kind_v17(SCRIPT_KIND_V17_P2PKH, &[0x11u8; 19]).is_err());
    let long160 = [0x11u8; 32];
    let (_, n) = decode_script_kind_v17(SCRIPT_KIND_V17_P2PKH, &long160).unwrap();
    assert_eq!(n, 20);
    let h256 = [0x22u8; 32];
    let (script, n) = decode_script_kind_v17(SCRIPT_KIND_V17_P2WSH, &h256).unwrap();
    assert_eq!(n, 32);
    assert_eq!(script.len(), 34);
    assert!(decode_script_kind_v17(SCRIPT_KIND_V17_P2WSH, &[0x22u8; 31]).is_err());
    let long256 = [0x22u8; 40];
    let (_, n) = decode_script_kind_v17(SCRIPT_KIND_V17_P2TR, &long256).unwrap();
    assert_eq!(n, 32);
}

/// Neighborhood of canonical OP_RETURN push length cells.
#[test]
fn op_return_push_length_cells() {
    assert_eq!(output_flags::OP_TRUE, 2);
    assert!(encode_op_return_push(&[]).is_err());
    let max = vec![0xab; 255];
    let enc = encode_op_return_push(&max).unwrap();
    assert_eq!(enc[0], rbitcoin_primitives::OP_RETURN);
    assert_eq!(canonical_op_return_push(&enc), Some(max.as_slice()));
    assert!(encode_op_return_push(&[0u8; 256]).is_err());
    let n76 = vec![0xcd; 76];
    let enc76 = encode_op_return_push(&n76).unwrap();
    assert_eq!(enc76[1], rbitcoin_primitives::OP_PUSHDATA1);
    assert_eq!(enc76[2], 76);
    assert_eq!(canonical_op_return_push(&enc76), Some(n76.as_slice()));
    let mut short76 = enc76.clone();
    short76.pop();
    assert!(canonical_op_return_push(&short76).is_none());
    let mut long76 = enc76.clone();
    long76.push(0);
    assert!(canonical_op_return_push(&long76).is_none());
    let mut n75 = vec![rbitcoin_primitives::OP_RETURN, 75];
    n75.extend(std::iter::repeat_n(0xee, 75));
    assert_eq!(canonical_op_return_push(&n75).unwrap().len(), 75);
}

/// An extent page splits a two-byte delta run before the extent stream fills.
///
/// The previous fk is `i - 1`. Reading the current fk makes every delta zero,
/// and 3000 one-byte zeros still fit, so the chunk stays whole.
#[test]
fn split_last_chunk_stops_two_byte_deltas_at_the_extent_page() {
    use rbitcoin_primitives::Fk;
    use rbitcoin_store::scripthash_pages::split_last_chunk_for_extent;
    let fks: Vec<Fk> = (0..3000).map(|i| Fk(2 + i * 128)).collect();
    let mut chunks = vec![(0, fks.len())];
    split_last_chunk_for_extent(&fks, &mut chunks);
    assert_eq!(chunks, vec![(0, 2036), (2036, 3000)]);
}
