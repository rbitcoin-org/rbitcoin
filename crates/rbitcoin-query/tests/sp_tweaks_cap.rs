use rbitcoin_primitives::{Fk, Height};
use rbitcoin_query::sp_tweaks::ThinTweakRangeLimits;
use rbitcoin_query::testutil::FixtureChain;
use rbitcoin_query::TxApply;
use rbitcoin_store::{InputRecord, OutputRecord, TxRecord};

fn header(h: u32, prev_fk: Fk, prev_hash: Option<[u8; 32]>) -> rbitcoin_store::HeaderRecord {
    rbitcoin_query::testutil::header_with_merkle_marker(h, prev_fk, prev_hash, 0xec)
}

/// A later height that lands exactly on `max_eligible` is still planned.
/// `>=` drops that height. The first height is outside the cap.
#[test]
fn thin_tweak_range_keeps_a_height_that_fills_the_eligible_cap() {
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sptweaks-cap");
    q.set_sptweaks_enabled(true, Height(0)).unwrap();
    let tweak = [0x02; 33];
    let mut script = rbitcoin_primitives::P2TR_PREFIX.to_vec();
    script.extend_from_slice(&[0x11; 32]);
    let p2tr = |marker: u8| TxApply {
        tx: TxRecord {
            txid: [marker; 32],
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        inputs: vec![InputRecord::coinbase(u32::MAX, vec![marker], vec![])],
        outputs: vec![OutputRecord::unspent(50_0000_0000, script.clone())],
    };
    let h0 = header(0, Fk::NULL, None);
    let fk0 = q.connect_block(Height(0), &h0, &[p2tr(1)]).unwrap();
    q.put_sp_tweaks_block(Height(0), fk0, &[Some(tweak)])
        .unwrap();
    let h1 = header(1, fk0, Some(h0.hash));
    let fk1 = q.connect_block(Height(1), &h1, &[p2tr(2)]).unwrap();
    q.put_sp_tweaks_block(Height(1), fk1, &[Some(tweak)])
        .unwrap();
    let limited = q
        .load_thin_tweaks_range(
            Height(0),
            ThinTweakRangeLimits {
                max_heights: 10,
                max_eligible: 2,
                ..ThinTweakRangeLimits::default()
            },
        )
        .unwrap();
    assert_eq!(limited.len(), 2, "a height that fills the cap stays");
    assert_eq!(limited[1].0, Height(1));
}

/// A coinbase parent is null. Dropping `!` keeps that edge and the spent
/// list is no longer empty.
#[test]
fn block_sp_outpoints_omits_the_coinbase_parent() {
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sptweaks-cap");
    let h0 = header(0, Fk::NULL, None);
    let script = {
        let mut s = rbitcoin_primitives::P2TR_PREFIX.to_vec();
        s.extend_from_slice(&[0x11; 32]);
        s
    };
    let fk0 = q
        .connect_block(
            Height(0),
            &h0,
            &[TxApply {
                tx: TxRecord {
                    txid: [1; 32],
                    version: 1,
                    locktime: 0,
                    input_count: 1,
                    output_count: 1,
                },
                inputs: vec![InputRecord::coinbase(u32::MAX, vec![1], vec![])],
                outputs: vec![OutputRecord::unspent(50_0000_0000, script)],
            }],
        )
        .unwrap();
    let out = q.block_sp_outpoints(fk0, false, true).unwrap();
    assert!(out.spent.is_empty(), "coinbase is not a spent outpoint");
}
