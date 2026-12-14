use rbitcoin_store::block_wire::*;

fn header() -> Vec<u8> {
    vec![0u8; HEADER_LEN]
}

fn compact(n: u64) -> Vec<u8> {
    let mut o = Vec::new();
    rbitcoin_primitives::write_compact_size(&mut o, n);
    o
}

fn coinbase_tx(n_in: u32) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&compact(u64::from(n_in)));
    for _ in 0..n_in {
        t.extend_from_slice(&[0u8; 32]);
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        t.extend_from_slice(&compact(2));
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    t.extend_from_slice(&compact(1));
    t.extend_from_slice(&0u64.to_le_bytes());
    t.extend_from_slice(&compact(1));
    t.push(0x51);
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

fn witness_tx(n_in: u32) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&1u32.to_le_bytes());
    t.push(0);
    t.push(1);
    t.extend_from_slice(&compact(u64::from(n_in)));
    for _ in 0..n_in {
        t.extend_from_slice(&[0u8; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&compact(0));
        t.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    t.extend_from_slice(&compact(1));
    t.extend_from_slice(&1u64.to_le_bytes());
    t.extend_from_slice(&compact(1));
    t.push(0x51);
    for _ in 0..n_in {
        t.extend_from_slice(&compact(1));
        t.extend_from_slice(&compact(1));
        t.push(0x51);
    }
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

/// `witness_tx(n_in)` as it is serialized without witness: no marker, no
/// flag, no stacks.
fn legacy_tx(n_in: u32) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&compact(u64::from(n_in)));
    for _ in 0..n_in {
        t.extend_from_slice(&[0u8; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&compact(0));
        t.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    t.extend_from_slice(&compact(1));
    t.extend_from_slice(&1u64.to_le_bytes());
    t.extend_from_slice(&compact(1));
    t.push(0x51);
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

fn block(txs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = header();
    p.extend_from_slice(&compact(txs.len() as u64));
    for t in txs {
        p.extend_from_slice(t);
    }
    p
}

#[test]
fn header_only_and_truncated_are_none() {
    assert_eq!(block_wire_input_count(&[]), None);
    assert_eq!(block_wire_input_count(&header()), None);
    let mut p = block(&[coinbase_tx(1)]);
    p.pop();
    assert_eq!(block_wire_input_count(&p), None);
    assert_eq!(block_wire_input_count(&block(&[])), Some(0));
    let mut trailing = block(&[coinbase_tx(1)]);
    trailing.push(0xff);
    assert_eq!(block_wire_input_count(&trailing), Some(1));
    assert_eq!(block_wire_input_count(&block(&[coinbase_tx(1)])), Some(1));
    assert_eq!(
        block_wire_input_count(&block(&[coinbase_tx(1), coinbase_tx(3)])),
        Some(4)
    );
    assert_eq!(block_wire_input_count(&block(&[witness_tx(2)])), Some(2));
    assert_eq!(
        block_wire_input_count(&block(&[coinbase_tx(1), witness_tx(2)])),
        Some(3)
    );
    let mut huge = header();
    huge.extend_from_slice(&compact(u64::from(u32::MAX)));
    assert_eq!(block_wire_input_count(&huge), None);
}

#[test]
fn flag_zero_tx_is_ten_bytes_without_inputs() {
    let dummy = vec![1, 0, 0, 0, 0x00, 0x00, 0, 0, 0, 0];
    let p = block(&[coinbase_tx(1), dummy.clone(), coinbase_tx(2)]);
    assert_eq!(block_wire_input_count(&p), Some(3));
    let mut short = block(&[dummy]);
    short.pop();
    assert_eq!(block_wire_input_count(&short), None);
}

#[test]
fn refuses_what_rust_bitcoin_refuses() {
    let mut flag2 = witness_tx(1);
    flag2[5] = 2;
    assert_eq!(block_wire_input_count(&block(&[flag2])), None);

    let mut bare = witness_tx(1);
    let lock = bare.len() - 4;
    bare.splice(lock - 3..lock, [0u8]);
    assert_eq!(block_wire_input_count(&block(&[bare])), None);

    let mut wide = header();
    wide.extend_from_slice(&[0xfd, 0x01, 0x00]);
    wide.extend_from_slice(&coinbase_tx(1));
    assert_eq!(block_wire_input_count(&wide), None);
}

#[test]
fn strip_witness_drops_marker_flag_and_stacks() {
    let dummy = vec![1, 0, 0, 0, 0x00, 0x00, 0, 0, 0, 0];
    let mut p = block(&[coinbase_tx(1), witness_tx(2), dummy.clone(), witness_tx(1)]);
    p[..HEADER_LEN].copy_from_slice(&[7u8; HEADER_LEN]);
    let mut want = block(&[coinbase_tx(1), legacy_tx(2), dummy, legacy_tx(1)]);
    want[..HEADER_LEN].copy_from_slice(&[7u8; HEADER_LEN]);
    assert_eq!(block_wire_strip_witness(&p), Some(want));
    let no_wit = block(&[coinbase_tx(1), coinbase_tx(3)]);
    assert_eq!(
        block_wire_strip_witness(&no_wit).as_deref(),
        Some(&no_wit[..])
    );
    assert_eq!(block_wire_strip_witness(&block(&[])), Some(block(&[])));
}

#[test]
fn strip_witness_refuses_what_the_input_count_refuses() {
    assert_eq!(block_wire_strip_witness(&header()), None);
    let mut short = block(&[witness_tx(1)]);
    short.pop();
    assert_eq!(block_wire_strip_witness(&short), None);

    let mut flag2 = witness_tx(1);
    flag2[5] = 2;
    assert_eq!(block_wire_strip_witness(&block(&[flag2])), None);

    let mut bare = witness_tx(1);
    let lock = bare.len() - 4;
    bare.splice(lock - 3..lock, [0u8]);
    assert_eq!(block_wire_strip_witness(&block(&[bare])), None);

    let mut wide = header();
    wide.extend_from_slice(&[0xfd, 0x01, 0x00]);
    wide.extend_from_slice(&coinbase_tx(1));
    assert_eq!(block_wire_strip_witness(&wide), None);
}

/// Neighborhood of `read_compact` 5-byte and 9-byte minimal CompactSize arms.
#[test]
fn read_compact_non_minimal_wide_encodings() {
    let mut off = 0usize;
    let five = [0xfeu8, 0xff, 0xff, 0x00, 0x00];
    assert!(read_compact(&five, &mut off).is_none());
    off = 0;
    let five_ok = [0xfeu8, 0x00, 0x00, 0x01, 0x00];
    assert_eq!(read_compact(&five_ok, &mut off), Some(0x1_0000));
    off = 0;
    let nine = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00];
    assert!(read_compact(&nine, &mut off).is_none());
    off = 0;
    let nine_ok = [0xffu8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    assert_eq!(read_compact(&nine_ok, &mut off), Some(0x1_0000_0000));
}

/// Legacy tx (one input) whose prevout txid starts with 0x01, so its bytes
/// 4 and 5 are `01 01`, with the given locktime.
fn legacy_tx_prevout_01(locktime: u32) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&compact(1));
    let mut txid = [0u8; 32];
    txid[0] = 0x01;
    t.extend_from_slice(&txid);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&compact(0));
    t.extend_from_slice(&u32::MAX.to_le_bytes());
    t.extend_from_slice(&compact(1));
    t.extend_from_slice(&1u64.to_le_bytes());
    t.extend_from_slice(&compact(1));
    t.push(0x51);
    t.extend_from_slice(&locktime.to_le_bytes());
    t
}

/// Kills three `block_wire_strip_witness` mutants the suite misses:
/// - `:59 ||` -> `&&`: a legacy tx with bytes `01 01` after the version
///   (1 input, prevout txid starting 0x01, about 1 in 256 legacy txs) is
///   not a BIP144 marker and must be copied as is.
/// - `:59 start + 4` -> `start - 4`: the marker check must look at this tx,
///   not at the previous tx's locktime (nonzero here).
/// - `:48 /` -> `%`: the tx-count sanity cap is "at least 10 bytes per tx";
///   a valid block whose byte count mod 10 is below its tx count must pass.
#[test]
fn strip_witness_checks_the_marker_of_each_tx_only() {
    let txs = vec![
        coinbase_tx(1),
        legacy_tx_prevout_01(1),
        witness_tx(1),
        legacy_tx_prevout_01(0x0100_0001),
        witness_tx(2),
    ];
    let p = block(&txs);
    let body = p.len() - HEADER_LEN - 1;
    assert!(
        body % 10 < txs.len(),
        "fixture must trip a `%` cap: body {body}"
    );
    let want = block(&[
        coinbase_tx(1),
        legacy_tx_prevout_01(1),
        legacy_tx(1),
        legacy_tx_prevout_01(0x0100_0001),
        legacy_tx(2),
    ]);
    assert_eq!(block_wire_strip_witness(&p), Some(want));
    assert_eq!(block_wire_input_count(&p), Some(6));
}
