//! bip-tripwire (draft): a block that spends a tripwire leaf trips its key
//! length for the block's descendants. Regtest's tripwire keys have known
//! secrets, so this chain trips length 32 with a real signature.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    absolute, transaction, Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness,
};
use rbitcoin_consensus::script::interpreter::{TRIPPED_SIG32, TRIPPED_SIG48};
use rbitcoin_consensus::{mine_regtest_paying, ChainParams, Milestone};
use rbitcoin_primitives::Height;
use rbitcoin_query::{accept_and_connect_block, Query};
use rbitcoin_store::tripwire_trips::{read_trips, write_trips};
use rbitcoin_test::{open_mature_regtest_with_spend, TestDatadir};

/// bip-tripwire's regtest secret for length 32.
const SECRET_32: &str = "36d7f79a007372fc10c1bf4eaa4d1fd4bc1c236c51639a42791245f1477a5f46";
const OP_TRIPSIG: u8 = 0xd5;

fn p2mr(leaf: &ScriptBuf) -> ScriptBuf {
    let hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
    let mut spk = vec![0x52, 0x20];
    spk.extend_from_slice(hash.as_byte_array());
    ScriptBuf::from_bytes(spk)
}

/// `OP_TRIPSIG <0xdead> OP_EQUAL`: true only when the element under it has a
/// tripped length.
fn probe_leaf() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![OP_TRIPSIG, 0x02, 0xde, 0xad, 0x87])
}

fn spend(prev: OutPoint, witness: Witness) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

/// Spends probe output `vout` of `fund` with an element of `len` bytes.
fn probe_spend(fund: Txid, vout: u32, len: usize) -> Transaction {
    let w = Witness::from_slice(&[vec![1u8; len], probe_leaf().into_bytes(), vec![0xc1]]);
    spend(OutPoint::new(fund, vout), w)
}

struct Chain {
    tip: BlockHash,
    time: u32,
    height: u32,
}

impl Chain {
    fn block(&self, txs: Vec<Transaction>) -> Block {
        mine_regtest_paying(
            self.tip,
            self.time + 600,
            self.height + 1,
            ScriptBuf::from_bytes(vec![0x51]),
            txs,
        )
    }

    fn connect(&mut self, q: &Query, params: &ChainParams, b: &Block) -> bool {
        let ok = accept_and_connect_block(q, params, Height(self.height + 1), b, Milestone::NONE)
            .is_ok();
        if ok {
            self.tip = b.block_hash();
            self.time = b.header.time;
            self.height += 1;
        }
        ok
    }
}

#[test]
fn a_trip_takes_effect_in_the_next_block_and_survives_restart() {
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut chain = Chain {
        tip: mature.tip_hash(),
        time: mature.blocks.last().unwrap().header.time,
        height: mature.tip_height(),
    };

    let secp = Secp256k1::new();
    let secret: Vec<u8> = bitcoin::hex::FromHex::from_hex(SECRET_32).unwrap();
    let sk = SecretKey::from_slice(&secret).unwrap();
    let kp = Keypair::from_secret_key(&secp, &sk);
    let (xonly, _) = kp.x_only_public_key();
    let trip_leaf = bitcoin::script::Builder::new()
        .push_slice(xonly.serialize())
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    assert_eq!(
        trip_leaf,
        rbitcoin_consensus::tripwire::tripwire_leaves(bitcoin::Network::Regtest)[0]
    );
    let tripwire_spk = p2mr(&trip_leaf);

    // Fund a P2MR output of the tripwire leaf and three probes from the height-2 coinbase.
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = vec![TxOut {
        value: Amount::from_sat(100_000_000),
        script_pubkey: tripwire_spk.clone(),
    }];
    for _ in 0..3 {
        fund.output.push(TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(&probe_leaf()),
        });
    }
    let fund_id = fund.compute_txid();
    let b = chain.block(vec![fund.clone()]);
    assert!(chain.connect(&q, &params, &b));
    assert!(
        !chain.connect(&q, &params, &chain.block(vec![probe_spend(fund_id, 1, 32)])),
        "nothing is tripped yet"
    );

    // Trip length 32.
    let mut trip = spend(OutPoint::new(fund_id, 0), Witness::new());
    let leaf_hash = TapLeafHash::from_script(&trip_leaf, LeafVersion::TapScript);
    let sighash = SighashCache::new(&trip)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[fund.output[0].clone()]),
            leaf_hash,
            TapSighashType::Default,
        )
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
    trip.input[0].witness = Witness::from_slice(&[
        sig.as_ref().to_vec(),
        trip_leaf.clone().into_bytes(),
        vec![0xc1],
    ]);
    assert!(
        !chain.connect(
            &q,
            &params,
            &chain.block(vec![trip.clone(), probe_spend(fund_id, 1, 32)])
        ),
        "a trip takes effect from the next block"
    );
    let trip_block = chain.block(vec![trip]);
    assert!(chain.connect(&q, &params, &trip_block));
    let store_dir = q.store.path().to_path_buf();
    // The rejected block above has a record too: assembly records a trip
    // before the block's other checks, and a record counts only for the
    // block's descendants.
    let recs = read_trips(&store_dir).unwrap();
    assert_eq!(recs.len(), 2);
    assert!(recs
        .iter()
        .all(|r| (r.height, r.trips) == (chain.height, TRIPPED_SIG32)));
    let rec = *recs
        .iter()
        .find(|r| r.block_hash == trip_block.block_hash().to_byte_array())
        .unwrap();
    assert_eq!(
        q.tripwire_tripped_after(&rec.block_hash, chain.height)
            .unwrap(),
        TRIPPED_SIG32
    );

    // A sibling of both, off their parent, has nothing tripped.
    let prev_fk = q
        .get_header_by_hash(&rec.block_hash)
        .unwrap()
        .unwrap()
        .1
        .prev_fk;
    let side = mine_regtest_paying(
        trip_block.header.prev_blockhash,
        trip_block.header.time + 1,
        chain.height,
        ScriptBuf::from_bytes(vec![0x51]),
        vec![],
    );
    let side_hash = side.block_hash().to_byte_array();
    q.put_header(&rbitcoin_query::convert::header_to_record(
        prev_fk,
        &side.header,
        side_hash,
    ))
    .unwrap();
    assert_eq!(
        q.tripwire_tripped_after(&side_hash, chain.height).unwrap(),
        0
    );

    // A record whose hash is not the header's at its fk is dropped at open:
    // here it claims length 48 for the trip block's fk.
    let mut forged = rec;
    forged.block_hash = [0x55; 32];
    forged.trips = TRIPPED_SIG48;
    write_trips(&store_dir, &[recs[0], forged, recs[1]]).unwrap();
    q.flush().unwrap();
    drop(q);
    let q = Query::open_or_create_tiny(td.store_path()).unwrap();
    assert_eq!(read_trips(&store_dir).unwrap(), recs);

    assert!(
        !chain.connect(&q, &params, &chain.block(vec![probe_spend(fund_id, 2, 48)])),
        "the forged record trips nothing"
    );
    assert!(chain.connect(&q, &params, &chain.block(vec![probe_spend(fund_id, 1, 32)])));
    assert_eq!(read_trips(&store_dir).unwrap(), recs);
}

/// Block connect skips scripts for a transaction the mempool verified. The
/// mempool verifies under the tip's tripped tripwires, which a block's may not
/// match, so a transaction with an OP_TRIPSIG script is never preverified.
#[test]
fn tripwire_scripts_are_never_preverified() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut chain = Chain {
        tip: mature.tip_hash(),
        time: mature.blocks.last().unwrap().header.time,
        height: mature.tip_height(),
    };
    // `OP_DUP OP_TRIPSIG OP_EQUAL` holds while the element's OP_CHECKSIG
    // tripwire has not tripped; `OP_TRUE` always.
    let untripped = ScriptBuf::from_bytes(vec![0x76, OP_TRIPSIG, 0x87]);
    let plain = ScriptBuf::from_bytes(vec![0x51]);
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [&untripped, &plain]
        .iter()
        .map(|leaf| TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(leaf),
        })
        .collect();
    let fund_id = fund.compute_txid();
    assert!(chain.connect(&q, &params, &chain.block(vec![fund])));

    let wire = Witness::from_slice(&[vec![1u8; 32], untripped.into_bytes(), vec![0xc1]]);
    let tripwire_tx = spend(OutPoint::new(fund_id, 0), wire);
    let plain_tx = spend(
        OutPoint::new(fund_id, 1),
        Witness::from_slice(&[plain.into_bytes(), vec![0xc1]]),
    );
    let hub = rbitcoin_net::MempoolHub::open_with_weight(
        td.path().join("mempool"),
        Arc::new(q),
        50_000_000,
    )
    .unwrap();
    hub.set_relay_enabled(true);
    hub.admit(&tripwire_tx).expect("admit the OP_TRIPSIG spend");
    hub.admit(&plain_tx).expect("admit the plain P2MR spend");

    let (_, preverified) = hub.tip_script_pres(&[tripwire_tx.clone(), plain_tx.clone()]);
    assert!(preverified.contains(&plain_tx.compute_txid().to_byte_array()));
    assert!(!preverified.contains(&tripwire_tx.compute_txid().to_byte_array()));
}

/// The mempool verifies under the tip's tripped tripwires, and when a block
/// changes them it evicts every OP_TRIPSIG spend.
#[test]
fn the_mempool_follows_the_tips_tripped_lengths() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let q = Arc::new(q);
    let mut chain = Chain {
        tip: mature.tip_hash(),
        time: mature.blocks.last().unwrap().header.time,
        height: mature.tip_height(),
    };
    let secret: Vec<u8> = bitcoin::hex::FromHex::from_hex(SECRET_32).unwrap();
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap());
    let trip_leaf = bitcoin::script::Builder::new()
        .push_slice(kp.x_only_public_key().0.serialize())
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    // Valid while length 32 is not tripped.
    let untripped = ScriptBuf::from_bytes(vec![0x76, OP_TRIPSIG, 0x87]);
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [&trip_leaf, &untripped, &untripped, &probe_leaf()]
        .iter()
        .map(|leaf| TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(leaf),
        })
        .collect();
    let fund_id = fund.compute_txid();
    assert!(chain.connect(&q, &params, &chain.block(vec![fund.clone()])));

    let hub = rbitcoin_net::MempoolHub::open_with_weight(
        td.path().join("mempool"),
        Arc::clone(&q),
        50_000_000,
    )
    .unwrap();
    hub.set_relay_enabled(true);
    let untripped_spend = |vout| {
        let w = Witness::from_slice(&[vec![1u8; 32], untripped.to_bytes(), vec![0xc1]]);
        spend(OutPoint::new(fund_id, vout), w)
    };
    let early = untripped_spend(1);
    hub.admit(&early).expect("valid while nothing is tripped");
    let tripped_only = probe_spend(fund_id, 3, 32);
    assert!(hub.admit(&tripped_only).is_err(), "32 is not tripped yet");

    let mut trip = spend(OutPoint::new(fund_id, 0), Witness::new());
    let sighash = SighashCache::new(&trip)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[fund.output[0].clone()]),
            TapLeafHash::from_script(&trip_leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
    trip.input[0].witness =
        Witness::from_slice(&[sig.as_ref().to_vec(), trip_leaf.to_bytes(), vec![0xc1]]);
    let trip_block = chain.block(vec![trip.clone()]);
    assert!(chain.connect(&q, &params, &trip_block));
    hub.remove_for_block(&[trip_block.txdata[0].compute_txid(), trip.compute_txid()]);

    assert!(
        !hub.contains(&early.compute_txid()),
        "a trip evicts OP_TRIPSIG spends"
    );
    hub.admit(&tripped_only).expect("valid once 32 is tripped");
    assert!(hub.admit(&untripped_spend(2)).is_err(), "32 is tripped");
}

/// A reorg onto a branch without the trip untrips the length: no record
/// needs undoing, because a record counts only for its block's descendants.
#[test]
fn a_reorg_off_the_trip_untrips_the_length() {
    use rbitcoin_net::{AcceptOutcome, ChainHub};
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let hub = ChainHub::new(q, params, Milestone::NONE);
    let mut chain = Chain {
        tip: mature.tip_hash(),
        time: mature.blocks.last().unwrap().header.time,
        height: mature.tip_height(),
    };
    let secret: Vec<u8> = bitcoin::hex::FromHex::from_hex(SECRET_32).unwrap();
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap());
    let trip_leaf = bitcoin::script::Builder::new()
        .push_slice(kp.x_only_public_key().0.serialize())
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [&trip_leaf, &probe_leaf()]
        .iter()
        .map(|leaf| TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(leaf),
        })
        .collect();
    let fund_id = fund.compute_txid();
    let accept = |chain: &mut Chain, b: Block| {
        let ok = matches!(
            hub.accept_block(b.clone()),
            Ok(AcceptOutcome::Accepted { .. })
        );
        if ok {
            chain.tip = b.block_hash();
            chain.time = b.header.time;
            chain.height += 1;
        }
        ok
    };
    let b = chain.block(vec![fund.clone()]);
    assert!(accept(&mut chain, b));
    let fork = Chain { ..chain };

    let mut trip = spend(OutPoint::new(fund_id, 0), Witness::new());
    let sighash = SighashCache::new(&trip)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[fund.output[0].clone()]),
            TapLeafHash::from_script(&trip_leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
    trip.input[0].witness =
        Witness::from_slice(&[sig.as_ref().to_vec(), trip_leaf.to_bytes(), vec![0xc1]]);
    let b = chain.block(vec![trip]);
    assert!(accept(&mut chain, b));
    let tripped_tip = chain.tip.to_byte_array();
    assert_eq!(
        hub.query
            .tripwire_tripped_after(&tripped_tip, chain.height)
            .unwrap(),
        TRIPPED_SIG32
    );

    // Two empty blocks off the funding block outweigh the trip.
    let mut side = fork;
    let mut branch = Vec::new();
    for _ in 0..2 {
        let mut b = side.block(vec![]);
        b.header.time += 1;
        b.header.merkle_root = b.compute_merkle_root().unwrap();
        rbitcoin_consensus::grind_regtest_pow(&mut b.header);
        side.tip = b.block_hash();
        side.time = b.header.time;
        side.height += 1;
        branch.push(Arc::new(b));
    }
    assert!(matches!(
        hub.accept_branch(&branch),
        Ok(AcceptOutcome::Accepted { .. })
    ));
    assert_eq!(hub.tip_hash().unwrap(), side.tip);
    let b = side.block(vec![probe_spend(fund_id, 1, 32)]);
    assert!(!accept(&mut side, b), "32 is not tripped on this branch");
    let b = side.block(vec![]);
    assert!(accept(&mut side, b));
    assert_eq!(
        read_trips(hub.query.store.path()).unwrap().len(),
        1,
        "the record stays"
    );
}
