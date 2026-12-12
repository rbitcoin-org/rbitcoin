//! bip-tripwire (draft): the tripwire leaves and which tripwires a block trips.

use bitcoin::hex::FromHex;
use bitcoin::Network;
use bitcoin::Witness;
use rbitcoin_consensus::block::{ScriptVerifyFlags, ValidationContext};
use rbitcoin_consensus::params::ChainParams;
use rbitcoin_consensus::script::interpreter::{
    TRIPPED_SHRINCS, TRIPPED_SIG32, TRIPPED_SIG48, TRIPPED_SIG64,
};
use rbitcoin_consensus::tripwire::{spends_tripwire_script, trippable, tripwire_leaves, Tripwires};
use rbitcoin_consensus::Milestone;
use rbitcoin_primitives::Height;

fn hex(s: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(s).unwrap()
}

/// bip-tripwire's keys for SIG32, SIG48, SIG64 and SHRINCS.
const REGTEST_KEYS: [&str; 4] = [
    "5fd158775c70d081ac7712dce6941e860ca29724bf8cc24a44ecd7fe820f72de",
    "ef44268191054c8dcf1cd2ac00d9e4bae7be2938f890d96b8ed95c939cd9b683aabbd546d457221df4de0956dff328f5",
    "1add6d5a73bad5bbaaf8eeebb81aa495e8e4820ee994fa877a395b4133545e50df2d771c654f30932061d01abbef739b9ce8a4374b5a889279d69e825c9e1d72",
    "f1aef3238f16f51b649e61222864501f094c636e1ed3f7b8e072a063ca562eff63732f3aa4689c27affc655c93900cae",
];
const NUMS_KEYS: [&str; 4] = [
    "9a061feaca9b4b871d057ab0faa9498036410edcc9716436aaf126748476c1e0",
    "5d5827a4f42bd7fd0c751fcadad2eb7450064f4085e25e0f24ab9b60ab05b6199c751ccaaa95c3002c2f49b276cfe6de",
    "7d7e6780a3683204a4ae1c857c93c4723426e7ec5d0433eff498c56e2fc78f0d325f4c2acb0578d2c55624f1ab1562b6616114fb16e3ca745e566ea061b641cd",
    "302bb808785e6f2338075ebb3f793a626017e5dfe11e3c22c8320d65b7de3ae48858e0954222bf9decaf16767feb37d0",
];
const BITS: [u8; 4] = [TRIPPED_SIG32, TRIPPED_SIG48, TRIPPED_SIG64, TRIPPED_SHRINCS];
const ALL: u8 = TRIPPED_SIG32 | TRIPPED_SIG48 | TRIPPED_SIG64 | TRIPPED_SHRINCS;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSHRINCS: u8 = 0xd2;

/// `<key> op`, built by hand.
fn leaf_with(key: &str, op: u8) -> Vec<u8> {
    let key = hex(key);
    [&[key.len() as u8][..], &key, &[op]].concat()
}

/// The tripwire leaf of key `i`: `<K_T> OP_CHECKSIG`, or `OP_CHECKSHRINCS`
/// for SHRINCS, the last.
fn leaf_of(keys: &[&str; 4], i: usize) -> Vec<u8> {
    leaf_with(keys[i], if i == 3 { OP_CHECKSHRINCS } else { OP_CHECKSIG })
}

fn p2tr_spk() -> Vec<u8> {
    [&[0x51, 0x20][..], &[7; 32]].concat()
}

fn p2mr_spk() -> Vec<u8> {
    [&[0x52, 0x20][..], &[7; 32]].concat()
}

/// A P2TR control block with one merkle step, as for a leaf beside another.
fn p2tr_control() -> Vec<u8> {
    [&[0xc0][..], &[2; 32], &[3; 32]].concat()
}

#[test]
fn tripwire_leaves_match_the_bip_keys() {
    for (network, keys) in [
        (Network::Regtest, REGTEST_KEYS),
        (Network::Bitcoin, NUMS_KEYS),
        (Network::Testnet4, NUMS_KEYS),
        (Network::Signet, NUMS_KEYS),
    ] {
        let leaves = tripwire_leaves(network);
        for (i, l) in leaves.iter().enumerate() {
            assert_eq!(l.as_bytes(), leaf_of(&keys, i), "{network:?} leaf {i}");
        }
    }
}

/// A script-path spend of the leaf trips its tripwire, in P2TR and, while
/// P2MR is active, in P2MR; wherever the leaf sits in the tree.
#[test]
fn a_spend_of_the_tripwire_leaf_trips_its_tripwire() {
    let tw = Tripwires::with(Network::Regtest, ALL, true);
    let sig: &[u8] = &[1; 64];
    for (i, &bit) in BITS.iter().enumerate() {
        let l = leaf_of(&REGTEST_KEYS, i);
        let w = Witness::from_slice(&[sig, &l, &p2tr_control()]);
        assert_eq!(tw.trips(&p2tr_spk(), &w), bit, "P2TR leaf {i}");
        let w = Witness::from_slice(&[sig, &l, &[0xc1][..]]);
        assert_eq!(tw.trips(&p2mr_spk(), &w), bit, "P2MR leaf {i}");
        let w = Witness::from_slice(&[sig, &l, &p2tr_control(), &[0x50, 1][..]]);
        assert_eq!(tw.trips(&p2tr_spk(), &w), bit, "after an annex {i}");
    }
}

#[test]
fn other_spends_trip_nothing() {
    let tw = Tripwires::with(Network::Regtest, ALL, true);
    let sig: &[u8] = &[1; 64];
    let l = leaf_of(&REGTEST_KEYS, 0);
    let ctl = p2tr_control();
    let trips = |spk: &[u8], w: &[&[u8]]| tw.trips(spk, &Witness::from_slice(w));
    assert_eq!(trips(&p2tr_spk(), &[sig]), 0, "key path");
    assert_eq!(
        trips(&p2tr_spk(), &[sig, &[0x50, 1]]),
        0,
        "key path with an annex"
    );
    let mut other = l.clone();
    other.push(0x51);
    assert_eq!(
        trips(&p2tr_spk(), &[sig, &other, &ctl]),
        0,
        "another leaf with the key"
    );
    let mut v = ctl.clone();
    v[0] = 0xc2;
    assert_eq!(
        trips(&p2tr_spk(), &[sig, &l, &v]),
        0,
        "another leaf version"
    );
    assert_eq!(
        trips(&p2tr_spk(), &[sig, &l, &[]]),
        0,
        "empty control block"
    );
    let v0 = [&[0x00, 0x20][..], &[7; 32]].concat();
    assert_eq!(trips(&v0, &[sig, &l, &ctl]), 0, "P2WSH");
    assert_eq!(
        trips(&p2tr_spk()[..33], &[sig, &l, &ctl]),
        0,
        "short program"
    );
    assert_eq!(
        trips(&p2tr_spk(), &[sig, &leaf_of(&NUMS_KEYS, 0), &ctl]),
        0,
        "another network's key"
    );
    let without_p2mr = Tripwires::with(Network::Regtest, ALL, false);
    assert_eq!(
        without_p2mr.trips(&p2mr_spk(), &Witness::from_slice(&[sig, &l, &[0xc1][..]])),
        0,
        "P2MR before it is active"
    );
    let only_32 = Tripwires::with(Network::Regtest, TRIPPED_SIG32, true);
    let l48 = leaf_of(&REGTEST_KEYS, 1);
    assert_eq!(
        only_32.trips(&p2tr_spk(), &Witness::from_slice(&[sig, &l48, &ctl])),
        0,
        "a tripwire that is not trippable"
    );
    // The 48-byte keys of SIG48 and SHRINCS each trip only behind their own
    // signature opcode.
    for (key, op, what) in [
        (REGTEST_KEYS[1], OP_CHECKSHRINCS, "K_SIG48 OP_CHECKSHRINCS"),
        (REGTEST_KEYS[3], OP_CHECKSIG, "K_SHRINCS OP_CHECKSIG"),
    ] {
        assert_eq!(
            trips(&p2tr_spk(), &[sig, &leaf_with(key, op), &ctl]),
            0,
            "{what}"
        );
    }
    assert_eq!(
        Tripwires::NONE.trips(&p2tr_spk(), &Witness::from_slice(&[sig, &l, &ctl])),
        0
    );
}

/// A tripwire trips only while the tripwire and the deployment that verifies
/// its key type are active: before that, the key takes any signature. P2MR
/// is not needed: trips also come from P2TR.
#[test]
fn trippable_tripwires_follow_the_deployments() {
    let flags_at = |params: &ChainParams, h: u32| {
        let ctx = ValidationContext::at(params, Height(h), Milestone::NONE);
        ScriptVerifyFlags::consensus_at(&ctx, &[0; 32], true)
    };
    let regtest = ChainParams::regtest();
    assert_eq!(
        trippable(&flags_at(&regtest, 0)),
        TRIPPED_SIG32 | TRIPPED_SIG48 | TRIPPED_SIG64,
        "SHRINCS keys come with P2MR, from height 1"
    );
    let mut flags = flags_at(&regtest, 1);
    assert_eq!(trippable(&flags), ALL);
    let mainnet = ChainParams::for_network(rbitcoin_primitives::Network::Mainnet);
    assert_eq!(trippable(&flags_at(&mainnet, 1_000_000)), 0);
    flags.bkcurves_active = false;
    assert_eq!(trippable(&flags), TRIPPED_SIG32 | TRIPPED_SHRINCS);
    flags.checkshrincs_active = false;
    flags.p2mr_active = false;
    assert_eq!(trippable(&flags), TRIPPED_SIG32);
    flags.tripwire_active = false;
    assert_eq!(trippable(&flags), 0);
}

fn spending(witness: &[&[u8]]) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            witness: bitcoin::Witness::from_slice(witness),
            ..Default::default()
        }],
        output: vec![],
    }
}

#[test]
fn spends_tripwire_script_finds_the_leaf_script() {
    let leaf: &[u8] = &[0x76, 0xd5, 0x87];
    let elem: &[u8] = &[1; 32];
    let control: &[u8] = &[0xc1];
    assert!(spends_tripwire_script(&spending(&[elem, leaf, control])));
    assert!(
        spends_tripwire_script(&spending(&[elem, &[0x76, 0xd6, 0x87], control])),
        "OP_TRIPSHRINCS"
    );
    assert!(
        spends_tripwire_script(&spending(&[elem, leaf, control, &[0x50, 1]])),
        "after an annex"
    );
    assert!(!spends_tripwire_script(&spending(&[
        elem,
        &[0x51],
        control
    ])));
    assert!(
        !spends_tripwire_script(&spending(&[elem, &[0x01, 0xd5, 0x87], control])),
        "0xd5 pushed as data"
    );
    assert!(
        !spends_tripwire_script(&spending(&[elem, &[0xd5, 0x50], control])),
        "an OP_SUCCESSx script succeeds whatever is tripped"
    );
    let p2tr_control = [&[0xc0u8][..], &[2; 32]].concat();
    assert!(
        spends_tripwire_script(&spending(&[elem, leaf, &p2tr_control])),
        "a P2TR script path, whose control block holds the internal key"
    );
    assert!(!spends_tripwire_script(&spending(&[leaf])), "key path");
    assert!(!spends_tripwire_script(&spending(&[])));
}
