use rbitcoin_store::address_head::HeadLayout;
use rbitcoin_store::sp_tweaks_uring::*;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord, TxTable};

fn tmp_dir() -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled("sp-uring").unwrap()
}

fn tiny_table(dir: &std::path::Path) -> TxTable {
    TxTable::create_with_head_layout(
        dir,
        HeadLayout::new(rbitcoin_store::address_head::TINY_BITS).unwrap(),
    )
    .unwrap()
}

#[test]
fn filter_marks_only_p2tr_need_seqsigwit() {
    let dir = tmp_dir();
    let t = tiny_table(&dir);
    let p2tr = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[3u8; 32]);
        s
    };
    let op_true = vec![0x51];
    let a = TxRecord {
        txid: [1u8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let b = TxRecord {
        txid: [2u8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let ins = vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])];
    let fks = t
        .put_full_batch_indexed(
            &[
                (a, ins.clone(), vec![OutputRecord::unspent(1, op_true)]),
                (b, ins, vec![OutputRecord::unspent(2, p2tr)]),
            ],
            true,
        )
        .unwrap();
    let wave = load_tweak_wave(&t, &fks).unwrap();
    assert_eq!(wave.txs.len(), 2);
    assert!(
        !wave.txs[0].need_seqsigwit,
        "OP_TRUE must not load seqsigwit"
    );
    assert!(wave.txs[0].inputs.is_none());
    assert!(wave.txs[1].need_seqsigwit, "P2TR must need seqsigwit");
    assert_eq!(wave.txs[1].rec.input_count, 1);
    assert_eq!(wave.txs[1].inputs.as_ref().map(Vec::len), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A txid is an input to the tweak, so a wave whose own or parent txid cannot
/// be read fails. It does not go on with a zero or empty txid.
#[test]
fn an_unreadable_txid_fails_the_wave() {
    let dir = tmp_dir();
    let t = tiny_table(&dir);
    let p2tr = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[3u8; 32]);
        s
    };
    let rec = |b: u8| TxRecord {
        txid: [b; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    // The parent is the last row, so cutting the sidefile loses its txid only.
    let spend = InputRecord::prevout(
        [2u8; 32],
        rbitcoin_primitives::Fk(2),
        0,
        0xffff_ffff,
        Vec::new(),
        Vec::new(),
    );
    let coinbase = InputRecord::coinbase(u32::MAX, vec![0x01], vec![]);
    let fks = t
        .put_full_batch_indexed(
            &[
                (rec(1), vec![spend], vec![OutputRecord::unspent(1, p2tr)]),
                (
                    rec(2),
                    vec![coinbase],
                    vec![OutputRecord::unspent(2, vec![0x51])],
                ),
            ],
            true,
        )
        .unwrap();
    let wave = load_tweak_wave(&t, &fks[..1]).unwrap();
    assert_eq!(wave.parents.get(&2).map(|p| p.0), Some([2u8; 32]));

    t.txid_sidefile().truncate_to_count(1).unwrap();
    assert!(
        load_tweak_wave(&t, &fks[..1]).is_err(),
        "the parent's txid cannot be read"
    );
    assert!(
        load_tweak_wave(&t, &fks[1..]).is_err(),
        "the wave's own txid cannot be read"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
