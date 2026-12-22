use std::mem::size_of;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::Encodable;
use bitcoin::hashes::{sha256, sha256d, Hash};
use bitcoin::{Transaction, TxOut};
use rbitcoin_consensus::tx_precompute::*;
use rbitcoin_primitives::script_sigop_count;

use bitcoin::script::ScriptBuf;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, TxIn, Witness};

fn oracle_sha_prevouts(tx: &Transaction) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    for i in &tx.input {
        i.previous_output.consensus_encode(&mut e).unwrap();
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

fn oracle_sha_sequences(tx: &Transaction) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    for i in &tx.input {
        i.sequence.consensus_encode(&mut e).unwrap();
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

fn oracle_sha_outputs(tx: &Transaction) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    for o in &tx.output {
        o.consensus_encode(&mut e).unwrap();
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

fn oracle_sigops(tx: &Transaction) -> u64 {
    let mut n = 0u64;
    for inp in &tx.input {
        n = n.saturating_add(script_sigop_count(inp.script_sig.as_bytes(), false));
    }
    for out in &tx.output {
        n = n.saturating_add(script_sigop_count(out.script_pubkey.as_bytes(), false));
    }
    n
}

fn assert_matches_rust_bitcoin(tx: &Transaction) {
    let p = TxPrecompute::from_tx(tx);
    assert_eq!(p.txid, tx.compute_txid().to_byte_array(), "txid");
    assert_eq!(p.wtxid, tx.compute_wtxid().to_byte_array(), "wtxid");
    assert_eq!(p.base_size, tx.base_size(), "base_size");
    assert_eq!(p.total_size, tx.total_size(), "total_size");
    assert_eq!(p.weight_wu(), tx.weight().to_wu(), "weight");
    assert_eq!(p.sigops, oracle_sigops(tx), "sigops");
    if sighash_midstates_for(tx) {
        assert_eq!(
            p.sha_prevouts(),
            Some(oracle_sha_prevouts(tx)),
            "sha_prevouts"
        );
        assert_eq!(
            p.sha_sequences(),
            Some(oracle_sha_sequences(tx)),
            "sha_sequences"
        );
        assert_eq!(p.sha_outputs(), Some(oracle_sha_outputs(tx)), "sha_outputs");
        assert_eq!(
            p.hash_prevouts(),
            Some(
                sha256::Hash::from_byte_array(p.sha_prevouts().unwrap())
                    .hash_again()
                    .to_byte_array()
            )
        );
    } else {
        assert_eq!(p.sha_prevouts(), None, "sha_prevouts");
        assert_eq!(p.sha_sequences(), None, "sha_sequences");
        assert_eq!(p.sha_outputs(), None, "sha_outputs");
        assert_eq!(p.hash_prevouts(), None);
    }
}

fn assert_connect_matches_ids(tx: &Transaction) {
    let full = TxPrecompute::from_tx(tx);
    let c = TxPrecompute::from_tx_connect(tx);
    assert_eq!(c.txid, full.txid, "txid");
    assert_eq!(c.wtxid, full.wtxid, "wtxid");
    assert_eq!(c.base_size, full.base_size, "base_size");
    assert_eq!(c.total_size, full.total_size, "total_size");
    assert_eq!(c.weight_wu(), full.weight_wu(), "weight");
    assert_eq!(c.sigops, full.sigops, "sigops");
    assert_eq!(c.out_sum, full.out_sum, "out_sum");
    assert_eq!(c.has_witness, full.has_witness, "has_witness");
    assert_eq!(c.sha_prevouts(), None);
    assert_eq!(c.sha_sequences(), None);
    assert_eq!(c.sha_outputs(), None);
    assert_eq!(c.hash_prevouts(), None);
    assert_eq!(c.hash_sequence(), None);
    assert_eq!(c.hash_outputs(), None);
}

fn legacy_1in() -> Transaction {
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([0x11; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(vec![0x51, 0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![rbitcoin_consensus::testutil::op_true_out(50_000)],
    }
}

fn p2wpkh_like() -> Transaction {
    let mut tx = legacy_1in();
    tx.input[0].script_sig = ScriptBuf::new();
    tx.input[0].witness = Witness::from_slice(&[vec![0x30; 71], vec![0x02; 33]]);
    tx
}

/// One empty witness and one non-empty, so the witness section is not a single stack.
fn two_input_witness() -> Transaction {
    let mut tx = legacy_1in();
    tx.input.push(TxIn {
        previous_output: OutPoint {
            txid: bitcoin::Txid::from_byte_array([0x22; 32]),
            vout: 3,
        },
        script_sig: ScriptBuf::from_bytes(vec![0x01, 0x02]),
        sequence: Sequence::ZERO,
        witness: Witness::new(),
    });
    tx.input[0].script_sig = ScriptBuf::new();
    tx.input[0].witness = Witness::from_slice(&[vec![0x30; 71], vec![0x02; 33]]);
    tx.output.push(rbitcoin_consensus::testutil::tx_out(
        9,
        ScriptBuf::from_bytes(vec![0x51, 0x52]),
    ));
    tx
}

fn coinbase_witness_nonce() -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x04, 0x01, 0x00, 0x00, 0x00]),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0xab; 32]]),
        }],
        output: vec![rbitcoin_consensus::testutil::op_true_out(50_0000_0000)],
    }
}

#[test]
fn tx_precompute_and_connect_match_rust_bitcoin() {
    let zero_in = rbitcoin_consensus::testutil::tx_v2(
        vec![],
        vec![rbitcoin_consensus::testutil::op_true_out(1)],
    );
    for tx in [legacy_1in(), p2wpkh_like(), zero_in.clone()] {
        assert_matches_rust_bitcoin(&tx);
        assert_connect_matches_ids(&tx);
    }
    assert!(TxPrecompute::from_tx(&zero_in).has_witness);
    assert_eq!(
        TxPrecompute::from_tx_connect(&zero_in).wtxid,
        zero_in.compute_wtxid().to_byte_array()
    );
    assert_eq!(size_of::<TxPrecompute>(), size_of::<TxConnectPrecompute>());
    let p2 = p2wpkh_like();
    assert_eq!(
        TxPrecompute::from_tx(&p2).sha_prevouts(),
        Some(oracle_sha_prevouts(&p2))
    );
}

fn assert_wire_matches_from_tx(tx: &Transaction) {
    use bitcoin::consensus::encode::serialize;
    let raw = serialize(tx);
    let spans = witness_wire(tx, &raw);
    if uses_segwit_serialization(tx) {
        let spans = spans.expect("witness wire spans");
        let base = spans.version.len() + spans.vin.len() + spans.vout.len() + spans.locktime.len();
        assert_eq!(base, tx.base_size());
    } else {
        assert!(spans.is_none());
    }
    let w = TxPrecompute::from_tx_wire(tx, &raw, true).expect("spans");
    let full = TxPrecompute::from_tx(tx);
    assert_eq!(w.txid, tx.compute_txid().to_byte_array(), "txid");
    assert_eq!(w.wtxid, sha256d::Hash::hash(&raw).to_byte_array(), "wtxid");
    assert_eq!(w.base_size, tx.base_size(), "base_size");
    assert_eq!(w.total_size, raw.len(), "total_size");
    assert_eq!(w.total_size, tx.total_size());
    assert_eq!(w.txid, full.txid);
    assert_eq!(w.wtxid, full.wtxid);
    assert_eq!(w.sigops, full.sigops, "sigops");
    assert_eq!(w.out_sum, full.out_sum, "out_sum");
    assert_eq!(w.has_witness, full.has_witness, "has_witness");
    assert_eq!(w.sha_prevouts(), full.sha_prevouts());
    let c = TxPrecompute::from_tx_wire(tx, &raw, false).expect("spans");
    assert_eq!(c.txid, full.txid);
    assert_eq!(c.wtxid, full.wtxid);
    assert_eq!(c.sha_prevouts(), None);
    if !c.has_witness {
        assert_eq!(c.txid, c.wtxid, "legacy wtxid == txid");
    }
}

#[test]
fn from_tx_wire_matches_from_tx_on_legacy_and_witness() {
    for tx in [
        legacy_1in(),
        p2wpkh_like(),
        two_input_witness(),
        coinbase_witness_nonce(),
    ] {
        assert_wire_matches_from_tx(&tx);
    }
}

#[test]
fn flag_zero_wire_is_one_slice() {
    let raw = [2u8, 0, 0, 0, 0, 0, 7, 0, 0, 0];
    let flag = decode_flag_zero_tx(&raw).expect("flag zero");
    assert!(
        witness_wire(&flag, &raw).is_none(),
        "flag-zero is one slice"
    );
    let w = TxPrecompute::from_tx_wire(&flag, &raw, false).expect("flag zero");
    assert_eq!(w.txid, sha256d::Hash::hash(&raw).to_byte_array());
    assert_eq!(w.wtxid, w.txid);
    assert_eq!(w.base_size, flag.base_size());
    assert_eq!(w.total_size, raw.len());
    assert!(TxPrecompute::from_tx_wire(&p2wpkh_like(), &raw, false).is_none());
    assert!(flag_zero_wire(&raw));
    let mut marker = raw;
    marker[4] = 1;
    assert!(!flag_zero_wire(&marker));
    let mut with_out = flag.clone();
    with_out.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new(),
    });
    assert!(!flag_zero_tx(&with_out, &raw));
    let mut empty_out = legacy_1in();
    empty_out.output.clear();
    let empty_raw = bitcoin::consensus::encode::serialize(&empty_out);
    assert!(!flag_zero_tx(&empty_out, &empty_raw));
    assert!(witness_wire(&empty_out, &empty_raw).is_none());
    let legacy = legacy_1in();
    let legacy_raw = bitcoin::consensus::encode::serialize(&legacy);
    let spans = legacy_spans(&legacy, &legacy_raw).expect("legacy spans");
    let (txid, _) = hash_wire_sighash(&legacy, &spans).expect("legacy sighash");
    assert_eq!(txid, legacy.compute_txid().to_byte_array());
}

#[test]
fn sighash_midstates_skip_legacy_and_coinbase() {
    use bitcoin::consensus::encode::serialize;
    for tx in [legacy_1in(), coinbase_witness_nonce()] {
        let raw = serialize(&tx);
        let w = TxPrecompute::from_tx_wire(&tx, &raw, true).expect("wire");
        assert!(w.sha_prevouts().is_none());
        assert!(w.sha_sequences().is_none());
        assert!(w.sha_outputs().is_none());
        assert_eq!(w.txid, tx.compute_txid().to_byte_array());
        let full = TxPrecompute::from_tx(&tx);
        assert!(full.sha_prevouts().is_none());
        assert_eq!(full.txid, w.txid);
        assert_eq!(full.wtxid, w.wtxid);
    }
    let tx = p2wpkh_like();
    let raw = serialize(&tx);
    let w = TxPrecompute::from_tx_wire(&tx, &raw, true).expect("wire");
    assert_eq!(w.sha_prevouts(), Some(oracle_sha_prevouts(&tx)));
    assert_eq!(w.sha_sequences(), Some(oracle_sha_sequences(&tx)));
    assert_eq!(w.sha_outputs(), Some(oracle_sha_outputs(&tx)));
    let mut prevouts = Vec::new();
    for input in &tx.input {
        input
            .previous_output
            .consensus_encode(&mut prevouts)
            .unwrap();
    }
    assert_eq!(
        w.hash_prevouts().unwrap(),
        sha256d::Hash::hash(&prevouts).to_byte_array()
    );
    let off = TxPrecompute::from_tx_wire(&tx, &raw, false).expect("wire");
    assert!(off.sha_prevouts().is_none());
}

#[test]
fn sighash_midstates_come_from_wire_spans() {
    use bitcoin::consensus::encode::serialize;
    let tx = two_input_witness();
    let raw = serialize(&tx);
    let spans = witness_wire(&tx, &raw).expect("spans");
    let (txid, [prev, seq, outs]) = hash_wire_sighash(&tx, &spans).expect("span sighash");
    assert_eq!(txid, tx.compute_txid().to_byte_array());
    assert_eq!(prev, oracle_sha_prevouts(&tx));
    assert_eq!(seq, oracle_sha_sequences(&tx));
    assert_eq!(outs, oracle_sha_outputs(&tx));
    let w = TxPrecompute::from_tx_wire(&tx, &raw, true).expect("wire");
    assert_eq!(w.sha_prevouts(), Some(prev));
    assert_eq!(w.sha_sequences(), Some(seq));
    assert_eq!(w.sha_outputs(), Some(outs));
    let mut prevouts = Vec::new();
    let mut sequences = Vec::new();
    for input in &tx.input {
        input
            .previous_output
            .consensus_encode(&mut prevouts)
            .unwrap();
        input.sequence.consensus_encode(&mut sequences).unwrap();
    }
    let mut outputs = Vec::new();
    for output in &tx.output {
        output.consensus_encode(&mut outputs).unwrap();
    }
    assert_eq!(
        w.sha_prevouts().unwrap(),
        sha256::Hash::hash(&prevouts).to_byte_array()
    );
    assert_eq!(
        w.hash_prevouts().unwrap(),
        sha256d::Hash::hash(&prevouts).to_byte_array()
    );
    let script = w.as_script().expect("wire sighash");
    assert_eq!(w.hash_prevouts(), script.prevouts_d.get().copied());
    assert_eq!(
        w.sha_sequences().unwrap(),
        sha256::Hash::hash(&sequences).to_byte_array()
    );
    assert_eq!(
        w.hash_sequence().unwrap(),
        sha256d::Hash::hash(&sequences).to_byte_array()
    );
    assert_eq!(w.hash_sequence(), script.sequences_d.get().copied());
    assert_eq!(
        w.sha_outputs().unwrap(),
        sha256::Hash::hash(&outputs).to_byte_array()
    );
    assert_eq!(
        w.hash_outputs().unwrap(),
        sha256d::Hash::hash(&outputs).to_byte_array()
    );
    assert_eq!(w.hash_outputs(), script.outputs_d.get().copied());
}

#[test]
fn decode_block_precomputes_bounds_and_wire_len() {
    use bitcoin::consensus::encode::serialize;

    for (count, bytes, ok) in [(1, 10, true), (0, 0, true), (2, 15, false), (1, 9, false)] {
        assert_eq!(block_tx_count_fits(count, bytes), ok);
    }
    let mut bad = vec![0u8; 80];
    bad.push(0xff);
    bad.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(decode_block_precomputes(&bad, false).is_none());

    let min_tx = rbitcoin_consensus::testutil::tx_v1(vec![], vec![]);
    let raw_min = serialize(&min_tx);
    assert!((10..20).contains(&raw_min.len()));
    let mut min_blk = vec![0u8; 80];
    min_blk.push(1);
    min_blk.extend_from_slice(&raw_min);
    let (block, pres, _) = decode_block_precomputes(&min_blk, false).expect("one minimum tx");
    assert_eq!((block.txdata.len(), pres.len()), (1, 1));
    assert!(block.txdata[0].input.is_empty() && block.txdata[0].output.is_empty());

    let genesis = rbitcoin_consensus::testutil::regtest_genesis();
    let raw = serialize(&genesis);
    let (block, pres, _) = decode_block_precomputes(&raw, false).expect("decode");
    let want = TxPrecompute::from_tx_connect(&genesis.txdata[0]);
    assert_eq!(
        (
            block.header,
            pres.len(),
            pres[0].txid,
            pres[0].wtxid,
            pres[0].sha_prevouts()
        ),
        (
            genesis.header,
            genesis.txdata.len(),
            want.txid,
            want.wtxid,
            None
        )
    );

    let mut wblk = genesis;
    wblk.txdata = vec![p2wpkh_like(), legacy_1in()];
    let wraw = serialize(&wblk);
    let (decoded, wpres, _) = decode_block_precomputes(&wraw, false).expect("decode");
    assert!(
        wpres[0].has_witness && wpres[0].total_size > wpres[0].base_size && !wpres[1].has_witness
    );
    assert_eq!(
        block_wire_len_from_pres(decoded.txdata.len(), &wpres),
        wraw.len()
    );
}

/// Core's `UnserializeTransaction` reads an empty vin and flag 0 as a tx
/// with no inputs and no outputs; the locktime follows.
const FLAG_ZERO_TX: [u8; 10] = [2, 0, 0, 0, 0x00, 0x00, 7, 0, 0, 0];

#[test]
fn flag_zero_tx_decodes_with_core_txid() {
    use bitcoin::consensus::encode::serialize;
    let mut raw = vec![0u8; 80];
    raw.push(3);
    raw.extend_from_slice(&serialize(&legacy_1in()));
    raw.extend_from_slice(&FLAG_ZERO_TX);
    raw.extend_from_slice(&serialize(&legacy_1in()));
    let (block, pres, _) = decode_block_precomputes(&raw, false).unwrap();
    let tx = &block.txdata[1];
    assert!(tx.input.is_empty() && tx.output.is_empty());
    assert_eq!(
        (tx.version, tx.lock_time),
        (Version::TWO, LockTime::from_consensus(7))
    );
    let core = sha256d::Hash::hash(&FLAG_ZERO_TX).to_byte_array();
    assert_eq!(pres[1].txid, core);
    assert_eq!(tx.compute_txid().to_byte_array(), core);
    assert_eq!(pres[1].wtxid, core, "no witness: wtxid is the txid");
    assert_eq!(
        pres[2].txid, pres[0].txid,
        "the next tx starts after locktime"
    );
}

#[test]
fn pres_for_tip_from_connect_and_finish_spent() {
    let live = p2wpkh_like();
    let other = legacy_1in();
    let live_id = live.compute_txid().to_byte_array();
    let (pres, skip) = pres_for_tip(&[live.clone(), other], false, |tid| tid == live_id);
    assert_eq!(
        (
            pres.len(),
            pres[0].txid,
            pres[0].sha_prevouts(),
            pres[1].sha_prevouts(),
            skip.len()
        ),
        (2, live_id, None, None, 1)
    );
    assert!(skip.contains(&live_id));

    let (pres, skip) = pres_for_tip(std::slice::from_ref(&live), true, |_| {
        panic!("empty live-set must not probe")
    });
    assert!(skip.is_empty() && pres[0].sha_prevouts() == Some(oracle_sha_prevouts(&live)));

    let c = TxPrecompute::from_tx_connect(&live);
    assert!(c.sha_prevouts().is_none());
    let filled = TxScriptPrecompute::from_connect(c.into_connect(), &live);
    let full = TxScriptPrecompute::from_tx(&live);
    assert_eq!(
        (
            filled.txid,
            filled.wtxid,
            filled.sha_prevouts,
            filled.sha_sequences,
            filled.sha_outputs
        ),
        (
            full.txid,
            full.wtxid,
            full.sha_prevouts,
            full.sha_sequences,
            full.sha_outputs
        )
    );

    let prev = rbitcoin_consensus::testutil::tx_out(
        100_000,
        ScriptBuf::from_bytes(vec![0x00, 0x14].into_iter().chain([0xab; 20]).collect()),
    );
    let mut p = TxPrecompute::from_tx(&live);
    p.finish_spent(std::slice::from_ref(&prev));
    let mut ea = sha256::Hash::engine();
    let mut es = sha256::Hash::engine();
    prev.value.consensus_encode(&mut ea).unwrap();
    prev.script_pubkey.consensus_encode(&mut es).unwrap();
    assert_eq!(
        p.sha_amounts(),
        Some(sha256::Hash::from_engine(ea).to_byte_array())
    );
    assert_eq!(
        p.sha_scriptpubkeys(),
        Some(sha256::Hash::from_engine(es).to_byte_array())
    );
}
