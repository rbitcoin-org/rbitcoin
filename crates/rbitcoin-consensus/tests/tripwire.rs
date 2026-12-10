//! bip-tripwire (draft): the tripwire outputs and which lengths a block trips.

use bitcoin::hex::FromHex;
use bitcoin::Network;
use rbitcoin_consensus::block::{ScriptVerifyFlags, ValidationContext};
use rbitcoin_consensus::params::ChainParams;
use rbitcoin_consensus::script::interpreter::{TRIPPED_32, TRIPPED_48, TRIPPED_49, TRIPPED_64};
use rbitcoin_consensus::tripwire::{
    spends_tripwire_script, spk_trips, trippable, tripwire_outputs,
};
use rbitcoin_consensus::Milestone;
use rbitcoin_primitives::Height;

fn spk(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

/// The P2MR outputs of `<K_L> OP_CHECKSIG` (OP_CHECKSHRINCS for 49), computed
/// independently of this crate from the keys in bip-tripwire.
const REGTEST: [&str; 4] = [
    "5220caecc4cbcbf57d8bf41ebe5be424125817e053af1d8afac2f36939df57939ef7",
    "5220272d1b1f1da3de2492385c260d7b16cb4f6cac7ee971dff926e7e3d326c67ff8",
    "5220c083111245b8d934aedc4308ae1fdd4665b95853ff8459fd89f5d03d82c53192",
    "5220102b7d4c483190d26e314aba1c4dedc749b4d884f19d54f4ea91737b167af1a4",
];
const NUMS: [&str; 4] = [
    "522082d333c894c8da097f1abae3f9586936f665f78b72b9f719dc1ea7f2a83d7c8d",
    "5220bc3275a7e022fc8fa30ece8eea64e72aa4984bcfe783388b76000141f1d93ce9",
    "5220efc2cc0c28029059316939c30927df9fd84b2db4f4c8811f5c8ce777a843998c",
    "52208beccec07b0b635176237b81196ab27e1e71bc916673b75477f8a7a50fd0ece1",
];
const BITS: [u8; 4] = [TRIPPED_32, TRIPPED_48, TRIPPED_49, TRIPPED_64];

#[test]
fn tripwire_outputs_match_the_bip_keys() {
    for (network, want) in [
        (Network::Regtest, REGTEST),
        (Network::Bitcoin, NUMS),
        (Network::Testnet4, NUMS),
        (Network::Signet, NUMS),
    ] {
        let outputs = tripwire_outputs(network);
        for (i, hex) in want.iter().enumerate() {
            assert_eq!(outputs[i].to_vec(), spk(hex), "{network:?} output {i}");
            assert_eq!(
                spk_trips(network, &spk(hex)),
                BITS[i],
                "{network:?} output {i}"
            );
        }
    }
}

#[test]
fn other_outputs_trip_nothing() {
    let mut near = spk(REGTEST[0]);
    *near.last_mut().unwrap() ^= 1;
    assert_eq!(spk_trips(Network::Regtest, &near), 0);
    assert_eq!(spk_trips(Network::Regtest, &near[..33]), 0);
    assert_eq!(spk_trips(Network::Regtest, &spk(NUMS[0])), 0);
    assert_eq!(spk_trips(Network::Bitcoin, &spk(REGTEST[0])), 0);
}

/// A length trips only while the tripwire, P2MR and the deployment that
/// verifies its key type are active: before that, its output may be
/// spendable without a signature.
#[test]
fn trippable_lengths_follow_the_deployments() {
    let flags_at = |params: &ChainParams, h: u32| {
        let ctx = ValidationContext::at(params, Height(h), Milestone::NONE);
        ScriptVerifyFlags::consensus_at(&ctx, &[0; 32], true)
    };
    let regtest = ChainParams::regtest();
    assert_eq!(
        trippable(&flags_at(&regtest, 0)),
        0,
        "P2MR is active from height 1"
    );
    let mut flags = flags_at(&regtest, 1);
    assert_eq!(
        trippable(&flags),
        TRIPPED_32 | TRIPPED_48 | TRIPPED_49 | TRIPPED_64
    );
    let mainnet = ChainParams::for_network(rbitcoin_primitives::Network::Mainnet);
    assert_eq!(trippable(&flags_at(&mainnet, 1_000_000)), 0);
    flags.bkcurves_active = false;
    assert_eq!(trippable(&flags), TRIPPED_32 | TRIPPED_49);
    flags.checkshrincs_active = false;
    assert_eq!(trippable(&flags), TRIPPED_32);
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
    assert!(!spends_tripwire_script(&spending(&[leaf])), "key path");
    assert!(!spends_tripwire_script(&spending(&[])));
}
