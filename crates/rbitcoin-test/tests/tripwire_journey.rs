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

const OP_CHECKSIG: u8 = 0xac;
const OP_NOT: u8 = 0x91;

/// A user's key, not a tripwire's.
fn user_key() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[7u8; 32]).unwrap(),
    )
}

/// `<user key> OP_TRIPSIG OP_CHECKSIG`: a signature spends it only while
/// length 32 has not tripped.
fn user_leaf() -> ScriptBuf {
    let mut script = vec![0x20];
    script.extend_from_slice(&user_key().x_only_public_key().0.serialize());
    script.extend_from_slice(&[OP_TRIPSIG, OP_CHECKSIG]);
    ScriptBuf::from_bytes(script)
}

/// [`user_leaf`] then `OP_NOT`: an empty signature spends it, tripped or not.
fn either_leaf() -> ScriptBuf {
    let mut script = user_leaf().into_bytes();
    script.push(OP_NOT);
    ScriptBuf::from_bytes(script)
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

/// Spends `prev`, a P2MR output of [`user_leaf`] worth `spent`, with the
/// user's signature, paying 0.1 BTC in fees.
fn user_spend(prev: OutPoint, spent: &TxOut) -> Transaction {
    let leaf = user_leaf();
    let mut tx = spend(prev, Witness::new());
    tx.output[0].value = spent.value - Amount::from_sat(10_000_000);
    let sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(spent)),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &user_key());
    tx.input[0].witness =
        Witness::from_slice(&[sig.as_ref().to_vec(), leaf.into_bytes(), vec![0xc1]]);
    tx
}

/// Spends `prev`, a P2MR output of [`either_leaf`], with an empty signature.
fn either_spend(prev: OutPoint) -> Transaction {
    let w = Witness::from_slice(&[vec![], either_leaf().into_bytes(), vec![0xc1]]);
    spend(prev, w)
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

    // Fund a P2MR output of the tripwire leaf and three of the user's leaf
    // from the height-2 coinbase.
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = vec![TxOut {
        value: Amount::from_sat(100_000_000),
        script_pubkey: tripwire_spk.clone(),
    }];
    for _ in 0..3 {
        fund.output.push(TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(&user_leaf()),
        });
    }
    let fund_id = fund.compute_txid();
    let user = |vout: u32| user_spend(OutPoint::new(fund_id, vout), &fund.output[vout as usize]);
    let b = chain.block(vec![fund.clone()]);
    assert!(chain.connect(&q, &params, &b));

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
    // A block whose other spend fails trips nothing.
    let mut bad = user(2);
    let mut sig = bad.input[0].witness.to_vec();
    sig[0][0] ^= 1;
    bad.input[0].witness = Witness::from_slice(&sig);
    assert!(!chain.connect(&q, &params, &chain.block(vec![trip.clone(), bad])));
    let trip_block = chain.block(vec![trip, user(1)]);
    assert!(
        chain.connect(&q, &params, &trip_block),
        "a trip takes effect from the next block"
    );
    assert!(
        !chain.connect(&q, &params, &chain.block(vec![user(2)])),
        "32 is tripped"
    );
    let store_dir = q.store.path().to_path_buf();
    // The rejected block above has no record: a block's trip is recorded
    // once its scripts pass, before the tip that includes it commits.
    let recs = read_trips(&store_dir).unwrap();
    assert_eq!(recs.len(), 1);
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
    write_trips(&store_dir, &[forged, recs[0]]).unwrap();
    q.flush().unwrap();
    drop(q);
    let q = Query::open_or_create_tiny(td.store_path()).unwrap();
    assert_eq!(read_trips(&store_dir).unwrap(), recs);

    assert_eq!(
        q.tripwire_tripped_after(&chain.tip.to_byte_array(), chain.height)
            .unwrap(),
        TRIPPED_SIG32,
        "the forged record trips nothing"
    );
    assert!(!chain.connect(&q, &params, &chain.block(vec![user(3)])));
    assert!(chain.connect(&q, &params, &chain.block(vec![])));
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
    let plain = ScriptBuf::from_bytes(vec![0x51]);
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [&either_leaf(), &plain]
        .iter()
        .map(|leaf| TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(leaf),
        })
        .collect();
    let fund_id = fund.compute_txid();
    assert!(chain.connect(&q, &params, &chain.block(vec![fund])));

    let tripwire_tx = either_spend(OutPoint::new(fund_id, 0));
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
/// trips one it evicts every OP_TRIPSIG spend.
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
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [&trip_leaf, &user_leaf(), &user_leaf(), &either_leaf()]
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
    let untripped_spend =
        |vout: u32| user_spend(OutPoint::new(fund_id, vout), &fund.output[vout as usize]);
    let early = untripped_spend(1);
    hub.admit(&early).expect("valid while nothing is tripped");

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
    hub.admit(&either_spend(OutPoint::new(fund_id, 3)))
        .expect("an empty signature is valid either way");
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
    fund.output = [&trip_leaf, &user_leaf()]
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
    let b = side.block(vec![user_spend(OutPoint::new(fund_id, 1), &fund.output[1])]);
    assert!(accept(&mut side, b), "32 is not tripped on this branch");
    assert_eq!(
        read_trips(hub.query.store.path()).unwrap().len(),
        1,
        "the record stays"
    );
}

/// Regtest's length-32 tripwire key and its leaf.
fn trip_key() -> (Keypair, ScriptBuf) {
    let secret: Vec<u8> = bitcoin::hex::FromHex::from_hex(SECRET_32).unwrap();
    let kp = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&secret).unwrap());
    let leaf = bitcoin::script::Builder::new()
        .push_slice(kp.x_only_public_key().0.serialize())
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    (kp, leaf)
}

/// A mature regtest chain and a funding transaction whose outputs are P2MR
/// outputs of the length-32 tripwire leaf (vout 0), [`either_leaf`] (1, 2)
/// and [`user_leaf`] (3, 4), and the signed spend of vout 0 that trips 32.
struct Tripping {
    chain: Chain,
    fund: Transaction,
    trip: Transaction,
}

impl Tripping {
    fn new(mature: &rbitcoin_test::MatureRegtestChain) -> Self {
        let chain = Chain {
            tip: mature.tip_hash(),
            time: mature.blocks.last().unwrap().header.time,
            height: mature.tip_height(),
        };
        let (kp, trip_leaf) = trip_key();
        let cb2 = mature.blocks[2].txdata[0].compute_txid();
        let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
        fund.output = [
            &trip_leaf,
            &either_leaf(),
            &either_leaf(),
            &user_leaf(),
            &user_leaf(),
        ]
        .iter()
        .map(|leaf| TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: p2mr(leaf),
        })
        .collect();
        let mut trip = spend(OutPoint::new(fund.compute_txid(), 0), Witness::new());
        let sighash = SighashCache::new(&trip)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[fund.output[0].clone()]),
                TapLeafHash::from_script(&trip_leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .unwrap();
        let sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
        trip.input[0].witness =
            Witness::from_slice(&[sig.as_ref().to_vec(), trip_leaf.to_bytes(), vec![0xc1]]);
        Self { chain, fund, trip }
    }

    fn fund_id(&self) -> Txid {
        self.fund.compute_txid()
    }

    /// An OP_TRIPSIG spend valid whether or not length 32 has tripped.
    fn either(&self, vout: u32) -> Transaction {
        either_spend(OutPoint::new(self.fund_id(), vout))
    }

    /// Valid only while length 32 has not tripped.
    fn untripped_only(&self, vout: u32) -> Transaction {
        user_spend(
            OutPoint::new(self.fund_id(), vout),
            &self.fund.output[vout as usize],
        )
    }
}

/// IBD loads a batch before it writes the batch before it: the later batch
/// still runs under the trip of a block in the unwritten one.
#[test]
fn a_batch_loaded_before_the_tripping_batch_is_written_sees_the_trip() {
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let h = t.chain.height;
    let trip_block = t.chain.block(vec![t.trip.clone()]);
    let next = |tx: Transaction| {
        mine_regtest_paying(
            trip_block.block_hash(),
            trip_block.header.time + 600,
            h + 2,
            ScriptBuf::from_bytes(vec![0x51]),
            vec![tx],
        )
    };
    let run = |b: Block| {
        crate::consensus_rules::merged_write(
            &q,
            &params,
            &[(Height(h + 1), trip_block.clone()), (Height(h + 2), b)],
            &[1],
        )
    };
    assert!(run(next(t.untripped_only(3))).is_err(), "32 is tripped");
    assert_eq!(read_trips(q.store.path()).unwrap(), vec![]);
    assert_eq!(run(next(t.either(1))), Ok(()));
    assert_eq!(q.tip_height(), Some(Height(h + 2)));
    let recs = read_trips(q.store.path()).unwrap();
    assert_eq!(
        recs.iter().map(|r| (r.height, r.trips)).collect::<Vec<_>>(),
        vec![(h + 1, TRIPPED_SIG32)]
    );
}

/// The tripwire leaf's spend of `prev`, worth `spent`, signed by its regtest
/// key, with `control` as the control block.
fn trip_spend(prev: OutPoint, spent: &TxOut, control: Vec<u8>) -> Transaction {
    let (kp, leaf) = trip_key();
    let mut trip = spend(prev, Witness::new());
    let sighash = SighashCache::new(&trip)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(spent)),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
    trip.input[0].witness = Witness::from_slice(&[sig.as_ref().to_vec(), leaf.to_bytes(), control]);
    trip
}

/// An output with the tripwire leaf that is created and spent through it in
/// one block trips, as anywhere else (Core decides each transaction's trips
/// from the outputs it spends, earlier ones of the block included).
#[test]
fn a_tripwire_leaf_created_and_spent_in_one_block_trips() {
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone(), t.trip.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    assert!(
        !t.chain
            .connect(&q, &params, &t.chain.block(vec![t.untripped_only(3)])),
        "32 is tripped"
    );
    assert!(t
        .chain
        .connect(&q, &params, &t.chain.block(vec![t.either(1)])));
}

/// One confirm run: a block trips, and the next block of the same run is
/// checked under the trip.
#[test]
fn the_block_after_a_trip_in_one_run_sees_it() {
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let h = t.chain.height;
    let trip_block = t.chain.block(vec![t.trip.clone()]);
    let run = |tx: Transaction| {
        let next = mine_regtest_paying(
            trip_block.block_hash(),
            trip_block.header.time + 600,
            h + 2,
            ScriptBuf::from_bytes(vec![0x51]),
            vec![tx],
        );
        rbitcoin_query::confirm_wire_run(
            &q,
            &params,
            Milestone::NONE,
            &[(Height(h + 1), trip_block.clone()), (Height(h + 2), next)],
        )
    };
    assert!(run(t.untripped_only(3)).is_err(), "32 is tripped");
    assert!(run(t.either(1)).is_ok());
    assert_eq!(q.tip_height(), Some(Height(h + 2)));
}

/// The tripwire leaf trips from a P2TR script path too.
#[test]
fn a_p2tr_script_path_spend_of_the_tripwire_leaf_trips() {
    use bitcoin::taproot::TaprootBuilder;
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut chain = Chain {
        tip: mature.tip_hash(),
        time: mature.blocks.last().unwrap().header.time,
        height: mature.tip_height(),
    };
    let secp = Secp256k1::new();
    let (_, trip_leaf) = trip_key();
    let internal = user_key().x_only_public_key().0;
    let info = TaprootBuilder::new()
        .add_leaf(0, trip_leaf.clone())
        .unwrap()
        .finalize(&secp, internal)
        .unwrap();
    let control = info
        .control_block(&(trip_leaf, LeafVersion::TapScript))
        .unwrap()
        .serialize();
    let cb2 = mature.blocks[2].txdata[0].compute_txid();
    let mut fund = spend(OutPoint::new(cb2, 0), Witness::new());
    fund.output = [
        ScriptBuf::new_p2tr_tweaked(info.output_key()),
        p2mr(&user_leaf()),
    ]
    .into_iter()
    .map(|script_pubkey| TxOut {
        value: Amount::from_sat(100_000_000),
        script_pubkey,
    })
    .collect();
    let id = fund.compute_txid();
    let trip = trip_spend(OutPoint::new(id, 0), &fund.output[0], control);
    let user = user_spend(OutPoint::new(id, 1), &fund.output[1]);
    let b = chain.block(vec![fund]);
    assert!(chain.connect(&q, &params, &b));
    let b = chain.block(vec![trip]);
    assert!(chain.connect(&q, &params, &b));
    assert!(
        !chain.connect(&q, &params, &chain.block(vec![user])),
        "32 is tripped"
    );
}

/// A getblocktemplate proposal is checked under the tripwires its ancestors
/// tripped, as confirm checks the block.
#[test]
fn a_block_proposal_uses_the_tripped_lengths() {
    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let b = t.chain.block(vec![t.trip.clone()]);
    assert!(t.chain.connect(&q, &params, &b));

    let propose = |tx: Transaction| {
        let b = t.chain.block(vec![tx]);
        rbitcoin_net::check_block_proposal_with(&q, &params, Milestone::NONE, b.header.time, &b)
    };
    assert_eq!(propose(t.either(1)).map(|_| ()), Ok(()));
    assert!(propose(t.untripped_only(3)).is_err(), "32 is tripped");
    let b = t.chain.block(vec![t.either(1)]);
    assert!(t.chain.connect(&q, &params, &b), "confirm agrees");
}

/// When the tip's tripped tripwires cannot be read, the pool holds no
/// OP_TRIPSIG spend and admits none, whichever set it would need.
#[test]
fn an_unreadable_tripped_set_refuses_tripwire_spends() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let q = Arc::new(q);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let hub = rbitcoin_net::MempoolHub::open_with_weight(
        td.path().join("mempool"),
        Arc::clone(&q),
        50_000_000,
    )
    .unwrap();
    hub.set_relay_enabled(true);
    let trip_block = t.chain.block(vec![t.trip.clone()]);
    assert!(t.chain.connect(&q, &params, &trip_block));
    let trip_height = t.chain.height;
    hub.remove_for_block(&[trip_block.txdata[0].compute_txid(), t.trip.compute_txid()]);
    let held = t.either(1);
    hub.admit(&held).expect("valid with 32 tripped");

    // The next tip's tripped set walks back to the trip block's header.
    let next = t.chain.block(vec![]);
    assert!(t.chain.connect(&q, &params, &next));
    Query::fail_header_reads_at_height(Some(trip_height));
    hub.remove_for_block(&[next.txdata[0].compute_txid()]);
    let untripped = hub.admit(&t.untripped_only(3));
    let tripped = hub.admit(&t.either(2));
    let still_held = hub.contains(&held.compute_txid());
    Query::fail_header_reads_at_height(None);

    assert!(!still_held, "the pool cannot check what it holds");
    assert!(untripped.is_err(), "admitted under an unread tripped set");
    assert!(tripped.is_err(), "admitted under an unread tripped set");
    hub.sync_tripwire_tripped();
    hub.admit(&t.either(2)).expect("the set reads again");
}

/// A pool loaded from disk was verified under tripped tripwires its node may
/// no longer have: here the trip record is gone while the node is down, as
/// after a reorg off the trip. No OP_TRIPSIG spend survives the reopen.
#[test]
fn a_reopened_pool_drops_tripwire_spends() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let q = Arc::new(q);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let pool_dir = td.path().join("mempool");
    let hub =
        rbitcoin_net::MempoolHub::open_with_weight(&pool_dir, Arc::clone(&q), 50_000_000).unwrap();
    hub.set_relay_enabled(true);
    let trip_block = t.chain.block(vec![t.trip.clone()]);
    assert!(t.chain.connect(&q, &params, &trip_block));
    hub.remove_for_block(&[trip_block.txdata[0].compute_txid(), t.trip.compute_txid()]);
    let held = t.either(1);
    hub.admit(&held).expect("valid with 32 tripped");
    hub.flush().unwrap();
    drop(hub);

    let q = Arc::into_inner(q).expect("the pool let go of the query");
    let store_dir = q.store.path().to_path_buf();
    q.flush().unwrap();
    drop(q);
    write_trips(&store_dir, &[]).unwrap();
    let q = Arc::new(Query::open_or_create_tiny(td.store_path()).unwrap());
    let hub = rbitcoin_net::MempoolHub::open_with_weight(&pool_dir, q, 50_000_000).unwrap();
    assert!(!hub.contains(&held.compute_txid()));
    assert_eq!(hub.relay_seq_of(&held.compute_wtxid()), None);
}

/// IBD connects blocks without the pool's per-block maintenance. Leaving it,
/// the pool takes the tip's tripped tripwires.
#[test]
fn leaving_ibd_takes_the_tips_tripped_lengths() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let q = Arc::new(q);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let hub = rbitcoin_net::MempoolHub::open_with_weight(
        td.path().join("mempool"),
        Arc::clone(&q),
        50_000_000,
    )
    .unwrap();
    let early = t.untripped_only(3);
    hub.admit(&early).expect("valid while nothing is tripped");

    let b = t.chain.block(vec![t.trip.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    assert!(hub.begin_pool_maintenance());
    assert!(
        !hub.contains(&early.compute_txid()),
        "32 tripped during IBD"
    );
    hub.admit(&t.either(1)).expect("valid with 32 tripped");
    assert!(hub.admit(&t.untripped_only(4)).is_err(), "32 is tripped");
}

/// Invalidating the trip block, with no other branch to take, puts its
/// OP_TRIPSIG spends back under the new tip's tripped tripwires, and keeps
/// the pool's: a trip only makes spends fail, so undoing one fails none.
#[test]
fn invalidating_the_trip_reaccepts_its_tripwire_spends() {
    use crate::Admit;
    use rbitcoin_net::{AcceptOutcome, ChainHub};
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let hub = ChainHub::new(q, params, Milestone::NONE);
    let pool = Arc::new(
        rbitcoin_net::MempoolHub::open_with_weight(
            td.path().join("mempool"),
            Arc::clone(&hub.query),
            50_000_000,
        )
        .unwrap(),
    );
    pool.set_relay_enabled(true);
    assert!(hub.attach_mempool(Arc::clone(&pool)).is_ok());
    let mut t = Tripping::new(&mature);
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
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(accept(&mut t.chain, b));

    // The trip block's own spends run before its trip takes effect.
    let mined = t.untripped_only(3);
    let trip_block = t.chain.block(vec![t.trip.clone(), mined.clone()]);
    assert!(accept(&mut t.chain, trip_block.clone()));
    let held = t.either(1);
    pool.admit(&held).expect("valid with 32 tripped");
    assert!(
        pool.admit(&t.untripped_only(4)).is_err(),
        "the pool has 32 tripped"
    );

    rbitcoin_net::tip_accept::run_on_tip_accept(|| {
        hub.invalidate_block_inner(trip_block.block_hash())
    })
    .unwrap();
    assert_eq!(hub.tip_hash().unwrap(), trip_block.header.prev_blockhash);
    assert!(
        pool.contains(&mined.compute_txid()),
        "valid on the new tip, where 32 is not tripped"
    );
    assert!(
        pool.contains(&held.compute_txid()),
        "undoing a trip fails no spend"
    );
}

/// An orphan whose parent confirms in the block that trips its length is
/// checked under the tripped tripwires that block leaves.
#[test]
fn an_orphan_promoted_by_the_trip_block_sees_the_trip() {
    use crate::Admit;
    use std::sync::Arc;

    let td = TestDatadir::new().unwrap();
    let params = ChainParams::regtest();
    let (q, mature) = open_mature_regtest_with_spend(td.store_path(), &params);
    let q = Arc::new(q);
    let mut t = Tripping::new(&mature);
    let b = t.chain.block(vec![t.fund.clone()]);
    assert!(t.chain.connect(&q, &params, &b));
    let hub = rbitcoin_net::MempoolHub::open_with_weight(
        td.path().join("mempool"),
        Arc::clone(&q),
        50_000_000,
    )
    .unwrap();
    hub.set_relay_enabled(true);

    // The parent pays the user's leaf; its child holds only while 32 is not
    // tripped.
    let mut parent = t.either(1);
    parent.output[0].script_pubkey = p2mr(&user_leaf());
    let child = user_spend(OutPoint::new(parent.compute_txid(), 0), &parent.output[0]);
    assert!(hub.admit(&child).is_err(), "its parent is missing");
    assert_eq!(hub.orphan_count(), 1);

    let trip_block = t.chain.block(vec![t.trip.clone(), parent.clone()]);
    assert!(t.chain.connect(&q, &params, &trip_block));
    let mined: Vec<Txid> = trip_block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid())
        .collect();
    hub.remove_for_block(&mined);
    assert!(
        !hub.contains(&child.compute_txid()),
        "refused under the trip its parent's block made"
    );
}
