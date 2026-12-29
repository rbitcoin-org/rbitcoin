use bitcoin_hashes::{hash160, sha256, Hash as _};
use rbitcoin_primitives::{Fk, Height};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::hashhead::HeadOpenOpts;
use rbitcoin_store::index_build_uring::{read_index_window, IndexHeight};
use rbitcoin_store::sp_tweaks_uring::load_tweak_wave;
use rbitcoin_store::store_secret::StoreSecret;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tx_table::{txstat_placeholder, OutputRecord, TxRecord, TxTable};
use rbitcoin_store::{ClassAFormat, InputParent, InputRecord, SeqsigwitCodec, SeqsigwitRow};
use std::sync::Arc;

/// Where the test body starts. A record's mask follows its offset.
const BASE: u64 = 1000;

fn codec() -> SeqsigwitCodec {
    let dir = TempDir::labeled("compact-seqsigwit").unwrap();
    let secret = StoreSecret::load_or_create(dir.path()).unwrap();
    SeqsigwitCodec::masked(ClassAFormat::Compact, secret)
}

/// A strict DER signature with `r` = `[r; 32]` and `s` = `[7; 32]`.
fn sig(r: u8, hashtype: u8) -> Vec<u8> {
    let pad = u8::from(r >= 0x80);
    let mut der = vec![0x30, 68 + pad, 2, 32 + pad];
    der.extend((pad == 1).then_some(0));
    der.extend_from_slice(&[r; 32]);
    der.extend_from_slice(&[2, 32]);
    der.extend_from_slice(&[7; 32]);
    der.push(hashtype);
    der
}

fn key(tag: u8, x: u8) -> Vec<u8> {
    let len = if tag == 4 { 64 } else { 32 };
    [vec![tag], vec![x; len]].concat()
}

fn push(item: &[u8]) -> Vec<u8> {
    [&[item.len() as u8], item].concat()
}

fn multisig(m: u8, keys: &[Vec<u8>]) -> Vec<u8> {
    let mut script = vec![0x50 + m];
    keys.iter().for_each(|k| script.extend(push(k)));
    script.extend_from_slice(&[0x50 + keys.len() as u8, 0xae]);
    script
}

fn input(sequence: u32, script_sig: Vec<u8>, witness: &[Vec<u8>]) -> InputRecord {
    InputRecord::unstamped([0; 32], sequence, script_sig, witness.to_vec())
}

fn nested_key(key: &[u8]) -> Vec<u8> {
    let hash = hash160::Hash::hash(key).to_byte_array();
    [&[0x16, 0, 0x14], &hash[..]].concat()
}

fn nested_script(script: &[u8]) -> Vec<u8> {
    let hash = sha256::Hash::hash(script).to_byte_array();
    [&[0x22, 0, 0x20], &hash[..]].concat()
}

const FINAL: u32 = u32::MAX;

/// Records of one block, masked, with each record's body offset.
fn body(codec: &SeqsigwitCodec, txs: &[Vec<InputRecord>]) -> (Vec<u8>, Vec<(u64, usize)>) {
    let mut encoder = codec.encoder();
    encoder.start_block();
    let (mut body, mut spans) = (Vec::new(), Vec::new());
    for tx in txs {
        let at = body.len();
        encoder.encode(tx, &mut body);
        spans.push((BASE + at as u64, body.len() - at));
    }
    codec.mask_body(BASE, &mut body);
    (body, spans)
}

fn rows<'a>(
    body: &'a [u8],
    spans: &[(u64, usize)],
    txs: &[Vec<InputRecord>],
) -> Vec<SeqsigwitRow<'a>> {
    let rows = spans.iter().zip(txs).map(|(&(at, len), tx)| SeqsigwitRow {
        at,
        raw: &body[(at - BASE) as usize..][..len],
        n_in: tx.len() as u32,
    });
    rows.collect()
}

fn clear(codec: &SeqsigwitCodec, inputs: &[InputRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    codec.encoder().encode(inputs, &mut out);
    out
}

#[test]
fn each_input_kind_has_these_bytes() {
    let codec = codec();
    let rs = |r: u8| [[r; 32], [7; 32]].concat();
    let (k2, k3, k4) = (key(2, 9), key(3, 9), key(4, 9));
    let short = vec![0xab; 5];
    let cases: Vec<(InputRecord, Vec<u8>)> = vec![
        (
            input(FINAL, vec![], &[sig(1, 1), k2.clone()]),
            [vec![0], rs(1), vec![9; 32]].concat(),
        ),
        // 0x83 is not SIGHASH_ALL, so its byte is stored. `r` needs a DER pad.
        (
            input(0xffff_fffd, vec![], &[sig(0x90, 0x83), k3.clone()]),
            [vec![1 << 3 | 1 << 1 | 1, 0x83], rs(0x90), vec![9; 32]].concat(),
        ),
        (
            input(0xffff_fffe, nested_key(&k3), &[sig(1, 1), k3.clone()]),
            [vec![5 << 3 | 2 << 1], rs(1), vec![9; 32]].concat(),
        ),
        (
            input(5, [push(&sig(1, 1)), push(&k4)].concat(), &[]),
            [vec![10 << 3 | 3 << 1, 5, 0, 0, 0], rs(1), vec![9; 64]].concat(),
        ),
        (
            input(FINAL, vec![], &[vec![3; 64]]),
            [vec![12 << 3], vec![3; 64]].concat(),
        ),
        // A P2SH scriptSig: the empty push, a signature, the redeem script.
        (
            input(
                FINAL,
                [vec![0], push(&sig(1, 2)), push(&short)].concat(),
                &[],
            ),
            [vec![13 << 3, 3, 0, 0xfb, 2], rs(1), push(&short)].concat(),
        ),
        (
            input(FINAL, vec![0x51], &[vec![], short.clone()]),
            [vec![14 << 3, 1, 0x51, 2, 0], push(&short)].concat(),
        ),
        (
            input(
                FINAL,
                nested_script(&multisig(1, &[k2.clone(), k4.clone()])),
                &[vec![], sig(1, 1), multisig(1, &[k2.clone(), k4.clone()])],
            ),
            [
                vec![15 << 3, 3, 0, 0xfa],
                rs(1),
                vec![0xf8, 1 << 4 | 2, 0],
                vec![9; 32],
                vec![2],
                vec![9; 64],
            ]
            .concat(),
        ),
        (
            input(FINAL, vec![0x51, 0x52], &[]),
            vec![16 << 3, 2, 0x51, 0x52],
        ),
    ];
    for (rec, bytes) in &cases {
        assert_eq!(&clear(&codec, std::slice::from_ref(rec)), bytes, "{rec:?}");
    }
    let one_tx = [cases.into_iter().map(|(rec, _)| rec).collect::<Vec<_>>()];
    let (body, spans) = body(&codec, &one_tx);
    let mut no_read = |_: &[(u64, u64)]| panic!("one record holds its own references");
    let got = codec.decode_rows(&rows(&body, &spans, &one_tx), BASE, &mut no_read);
    assert_eq!(got.unwrap(), one_tx);
}

/// Inputs that look like a compact kind and are not one keep every byte.
#[test]
fn near_misses_round_trip() {
    let codec = codec();
    let k2 = key(2, 9);
    let mut long_r = sig(1, 1);
    long_r.splice(3..4, [33, 0]);
    long_r[1] += 1;
    let huge = vec![0xcd; 70_000];
    let script = vec![0xee; 300];
    let pushdata1 = [vec![0x4c, 33], k2.clone()].concat();
    let small_int_keys = [vec![0x51, 0x51, 0xae], vec![0; 40]].concat();
    let txs = vec![vec![
        input(FINAL, vec![], &[long_r.clone(), k2.clone()]),
        input(FINAL, vec![], &[vec![], k2.clone()]),
        input(FINAL, vec![], &[sig(1, 1), key(4, 9)]),
        input(FINAL, vec![], &[sig(1, 1), key(5, 9)]),
        input(FINAL, nested_key(&key(2, 8)), &[sig(1, 1), k2.clone()]),
        input(FINAL, nested_script(&k2), &[sig(1, 1), key(2, 8)]),
        input(FINAL, [push(&sig(1, 1)), pushdata1].concat(), &[]),
        input(FINAL, [push(&sig(1, 1)), vec![0x51]].concat(), &[]),
        input(FINAL, [push(&sig(1, 1)), vec![0x4b, 1]].concat(), &[]),
        input(
            FINAL,
            [push(&sig(1, 1)), vec![0x4d, 44, 1], script.clone()].concat(),
            &[],
        ),
        input(FINAL, vec![], &[vec![3; 65]]),
        input(FINAL, vec![], &[huge.clone(), vec![1; 247], vec![1; 248]]),
        input(FINAL, vec![], &[script, small_int_keys, huge]),
        input(
            FINAL,
            vec![],
            &[multisig(1, std::slice::from_ref(&k2)), vec![0x51, 0xae]],
        ),
        input(FINAL, vec![], &[multisig(1, &[vec![6; 33]])]),
        input(FINAL, vec![], &[]),
    ]];
    let (body, spans) = body(&codec, &txs);
    // The second 70,000-byte item is a reference.
    assert!(body.len() < 73_000, "{}", body.len());
    let got = codec.decode_rows(&rows(&body, &spans, &txs), BASE, &mut |_| panic!("no read"));
    assert_eq!(got.unwrap(), txs);
}

/// A wallet read of one transaction gets the keys and scripts it refers to in
/// at most two reads. A whole block needs none.
#[test]
fn references_resolve_from_one_record_or_the_whole_block() {
    let codec = codec();
    let (a, b) = (key(2, 10), key(3, 11));
    let script = multisig(2, &[a.clone(), b.clone()]);
    let spend = |r| input(FINAL, vec![], &[vec![], sig(r, 1), script.clone()]);
    let txs = vec![
        vec![input(FINAL, vec![], &[sig(1, 1), a.clone()])],
        vec![input(FINAL, vec![], &[sig(2, 1), b.clone()])],
        // Holds the script, with both keys as references.
        vec![spend(3)],
        // A P2PKH input spends with the key a P2WPKH input stored.
        vec![
            input(FINAL, [push(&sig(4, 1)), push(&a)].concat(), &[]),
            spend(5),
        ],
    ];
    let (body, spans) = body(&codec, &txs);
    let all = rows(&body, &spans, &txs);
    let got = codec.decode_rows(&all, BASE, &mut |_| panic!("the block holds every target"));
    assert_eq!(got.unwrap(), txs);

    let mut reads = Vec::new();
    for (row, tx) in all.into_iter().zip(&txs) {
        let mut n = 0;
        let got = codec.decode_rows(&[row], BASE, &mut |ranges| {
            n += 1;
            let read =
                |&(at, len): &(u64, u64)| body[(at - BASE) as usize..][..len as usize].to_vec();
            Ok(ranges.iter().map(read).collect())
        });
        assert_eq!(&got.unwrap()[0], tx);
        reads.push(n);
    }
    assert_eq!(reads, [0, 0, 1, 2]);

    // The next block stores its own copy.
    let mut encoder = codec.encoder();
    let (mut first, mut second) = (Vec::new(), Vec::new());
    encoder.encode(&txs[0], &mut first);
    encoder.start_block();
    encoder.encode(&txs[0], &mut second);
    assert_eq!(first, second);
}

#[test]
fn damaged_records_are_refused() {
    let codec = codec();
    let refuse = |clear: &[u8], n_in: u32| {
        let mut raw = clear.to_vec();
        codec.mask_body(BASE, &mut raw);
        let row = SeqsigwitRow {
            at: BASE,
            raw: &raw,
            n_in,
        };
        // Whatever is asked for reads as a reference.
        let got = codec.decode_rows(&[row], BASE, &mut |ranges| {
            let read = ranges.iter().map(|&(at, len)| {
                let mut raw = vec![0xfc; len as usize];
                codec.mask_body(at, &mut raw);
                raw
            });
            Ok(read.collect())
        });
        assert!(
            matches!(got, Err(StoreError::Corrupt(_))),
            "{clear:?} {got:?}"
        );
    };
    let script_sig = [16 << 3, 1, 0x51];
    refuse(&[], 0);
    refuse(&script_sig, 2);
    refuse(&[script_sig, script_sig].concat(), 1);
    refuse(&[script_sig.as_slice(), &[0]].concat(), 0);
    refuse(&[17 << 3], 1);
    refuse(&[16 << 3 | 1, 0], 1);
    refuse(&[16 << 3 | 3 << 1, 1, 2], 1);
    refuse(&[16 << 3, 2, 0x51], 1);
    refuse(&[15 << 3, 0], 1);
    let item = |code: &[u8]| [&[14 << 3, 0, 1], code].concat();
    refuse(&item(&[0xf9]), 1);
    refuse(&item(&[0xff]), 1);
    refuse(&item(&[0xfd, 1]), 1);
    // References: to itself, before the file, over its own bytes, to nothing,
    // and to another reference.
    refuse(&item(&[0xfc, 0, 1]), 1);
    refuse(&item(&[0xfc, 0xe9, 0x07 + 1, 1]), 1);
    refuse(&item(&[0xfc, 1, 2]), 1);
    // A key reference one byte before the body's first record.
    refuse(
        &[&[3 << 3][..], &[1; 64], &[(66 << 2) as u8 | 0x80, 2]].concat(),
        1,
    );
    // CHECKMULTISIG with no signatures or no keys.
    refuse(&item(&[0xf8, 0x01, 0x00]), 1);
    refuse(&item(&[0xf8, 0x10]), 1);
    refuse(&item(&[0xfc, 10, 0]), 1);
    refuse(&item(&[0xfc, 100, 40]), 1);
    // A key form no reference has.
    refuse(&item(&[0xf8, 0x11, 3, 0xff, 0x7f]), 1);
    refuse(&item(&[0xf8, 0x11, 4]), 1);
}

/// Every table reader resolves references: one create, a span that starts
/// after the key it needs, the tweak loader, the index window, and the same
/// after a crash and a reopen.
#[test]
fn table_readers_resolve_references_inside_a_block() {
    let dir = TempDir::labeled("compact-table").unwrap();
    let opts = HeadOpenOpts::TINY.with_class_a(ClassAFormat::Compact);
    let t = TxTable::create_with_opts(dir.path(), opts).unwrap();
    let p2tr = [vec![0x51, 0x20], vec![0xab; 32]].concat();
    let create = |i: u8, reused: bool| {
        let mut ins = input(
            FINAL,
            vec![],
            &[sig(i, 1), key(2, if reused { 9 } else { i })],
        );
        ins.parent = match i {
            1 => InputParent::Coinbase,
            _ => InputParent::Prevout {
                create_fk: Fk(u64::from(i) - 1),
                vout: 0,
            },
        };
        let rec = TxRecord {
            txid: [i; 32],
            version: 2,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        };
        (
            Arc::new((rec, vec![OutputRecord::unspent(1, p2tr.clone())])),
            vec![ins],
        )
    };
    // Two blocks of three. All but the first of the six use one key.
    let creates: Vec<_> = (1..=6).map(|i| create(i, i > 1)).collect();
    let stats: Vec<_> = creates.iter().map(|_| txstat_placeholder()).collect();
    let blocks = [(Fk(1), Fk(1), 3), (Fk(2), Fk(4), 3)];
    t.put_full_batch_from_pins_with_txstat(&creates, true, &stats, &blocks)
        .unwrap();
    let lens = |t: &TxTable, n: u64| -> Vec<u64> {
        let fks: Vec<Fk> = (1..=n).map(Fk).collect();
        let ranges = t.seqsigwit_loc.range_batch(&fks).unwrap();
        ranges.into_iter().map(|r| r.unwrap().1).collect()
    };
    // Header, signature, then the key or a two-byte reference to it.
    assert_eq!(lens(&t, 6), [97, 97, 67, 97, 67, 67]);

    let want = |fk: u64| creates[fk as usize - 1].1.clone();
    let check = |t: &TxTable, n: u64| {
        for fk in 1..=n {
            assert_eq!(t.get_full(Fk(fk)).unwrap().1, want(fk));
            let wave = load_tweak_wave(t, &[Fk(fk)]).unwrap();
            assert_eq!(wave.txs[0].inputs, Some(want(fk)));
            let span = t.get_full_span(fk, n).unwrap();
            assert!((fk..).zip(span).all(|(fk, (_, ins, _))| ins == want(fk)));
        }
        let height = IndexHeight {
            height: Height(1),
            header_fk: Fk(1),
            first: Fk(3),
            n: n as u32 - 2,
            tweaks: true,
        };
        let window = read_index_window(t, &[height]).unwrap();
        for (fk, tx) in (3..).zip(&window.blocks[0].txs) {
            assert_eq!(tx.inputs, Some(want(fk)));
        }
    };
    check(&t, 6);

    // A crash keeps four creates' locator rows. Open cuts the rest, and the
    // block that is appended again refers only to its own records.
    t.flush().unwrap();
    t.seqsigwit_loc.truncate_to_count(4).unwrap();
    t.flush().unwrap();
    drop(t);
    let t = TxTable::open_with_opts(dir.path(), opts).unwrap();
    assert_eq!(t.count(), 4);
    check(&t, 4);
    let again = [(Fk(3), Fk(5), 2)];
    t.put_full_batch_from_pins_with_txstat(&creates[4..], true, &stats[4..], &again)
        .unwrap();
    assert_eq!(lens(&t, 6), [97, 97, 67, 97, 97, 67]);
    check(&t, 6);

    // Ranges in any order, one of earlier creates, and a create none covers.
    let last = [(Fk(4), Fk(9), 2), (Fk(1), Fk(2), 5), (Fk(3), Fk(7), 2)];
    t.put_full_batch_from_pins_with_txstat(&creates[1..], false, &stats[1..], &last)
        .unwrap();
    assert_eq!(lens(&t, 11)[6..], [97, 67, 97, 67, 97]);

    // With no block boundaries given, each create stands alone.
    let rows: Vec<_> = creates[1..3]
        .iter()
        .map(|(pin, ins)| (pin.0.clone(), ins.clone(), pin.1.clone()))
        .collect();
    t.put_full_batch_indexed(&rows, false).unwrap();
    assert_eq!(lens(&t, 13)[11..], [97, 97]);
}
