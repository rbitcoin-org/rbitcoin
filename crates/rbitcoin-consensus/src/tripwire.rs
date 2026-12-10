//! bip-tripwire (draft): the tripwire outputs, and which key lengths a block
//! trips by spending them.
//!
//! Each key length 32, 48, 49 and 64 has a tripwire output: the P2MR output of
//! the single leaf `<K_L> OP_CHECKSIG` (`OP_CHECKSHRINCS` for 49). The keys are
//! NUMS keys on every network but regtest, where they have known secrets so
//! that software can test a trip. A block that spends one trips that length
//! for its descendants. Whether a block trips is decided from the outputs it
//! spends, without running scripts.

use std::sync::OnceLock;

use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::script::{Builder, ScriptBuf};
use bitcoin::Network;

use crate::block::ScriptVerifyFlags;
use crate::script::interpreter::{
    tapscript_scan, TapscriptScan, OP_CHECKSHRINCS, SHRINCS_TAPSCRIPT_PUBKEY_SIZE, TRIPPED_32,
    TRIPPED_48, TRIPPED_49, TRIPPED_64,
};
use crate::script::p2tr::{tapleaf_hash, TAPSCRIPT_LEAF};

/// A tripwire scriptPubKey: `OP_2 <32-byte root>`.
pub type TripwireOutput = [u8; 34];

/// The tripwire keys of every network but regtest, for lengths 32, 48, 49 and
/// 64 (bip-tripwire, Tripwire keys and outputs).
const NUMS_KEYS: [&str; 4] = [
    "9a061feaca9b4b871d057ab0faa9498036410edcc9716436aaf126748476c1e0",
    "5d5827a4f42bd7fd0c751fcadad2eb7450064f4085e25e0f24ab9b60ab05b6199c751ccaaa95c3002c2f49b276cfe6de",
    "00302bb808785e6f2338075ebb3f793a626017e5dfe11e3c22c8320d65b7de3ae48858e0954222bf9decaf16767feb37d0",
    "7d7e6780a3683204a4ae1c857c93c4723426e7ec5d0433eff498c56e2fc78f0d325f4c2acb0578d2c55624f1ab1562b6616114fb16e3ca745e566ea061b641cd",
];

/// The regtest tripwire keys, whose secrets bip-tripwire gives.
const REGTEST_KEYS: [&str; 4] = [
    "5fd158775c70d081ac7712dce6941e860ca29724bf8cc24a44ecd7fe820f72de",
    "ef44268191054c8dcf1cd2ac00d9e4bae7be2938f890d96b8ed95c939cd9b683aabbd546d457221df4de0956dff328f5",
    "00f1aef3238f16f51b649e61222864501f094c636e1ed3f7b8e072a063ca562eff63732f3aa4689c27affc655c93900cae",
    "1add6d5a73bad5bbaaf8eeebb81aa495e8e4820ee994fa877a395b4133545e50df2d771c654f30932061d01abbef739b9ce8a4374b5a889279d69e825c9e1d72",
];

/// The tripped-length bit of each output, in key order.
const BITS: [u8; 4] = [TRIPPED_32, TRIPPED_48, TRIPPED_49, TRIPPED_64];

fn outputs_of(keys: &[&str; 4]) -> [TripwireOutput; 4] {
    keys.map(|hex| {
        let key = Vec::<u8>::from_hex(hex).expect("tripwire key hex");
        let push = bitcoin::script::PushBytesBuf::try_from(key.clone()).expect("tripwire key size");
        let leaf: ScriptBuf = if key.len() == SHRINCS_TAPSCRIPT_PUBKEY_SIZE {
            Builder::new()
                .push_slice(&push)
                .push_opcode(OP_CHECKSHRINCS.into())
                .into_script()
        } else {
            Builder::new()
                .push_slice(&push)
                .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
                .into_script()
        };
        let mut out = [0u8; 34];
        out[0] = 0x52; // OP_2
        out[1] = 0x20;
        out[2..].copy_from_slice(tapleaf_hash(TAPSCRIPT_LEAF, &leaf).as_byte_array());
        out
    })
}

/// The four tripwire outputs of `network`, for lengths 32, 48, 49 and 64.
pub fn tripwire_outputs(network: Network) -> &'static [TripwireOutput; 4] {
    static NUMS: OnceLock<[TripwireOutput; 4]> = OnceLock::new();
    static REGTEST: OnceLock<[TripwireOutput; 4]> = OnceLock::new();
    match network {
        Network::Regtest => REGTEST.get_or_init(|| outputs_of(&REGTEST_KEYS)),
        _ => NUMS.get_or_init(|| outputs_of(&NUMS_KEYS)),
    }
}

/// The tripped-length bit of `spk` when it is one of `network`'s tripwire
/// outputs, else 0. Costs one length comparison for any other output.
#[inline]
pub fn spk_trips(network: Network, spk: &[u8]) -> u8 {
    if spk.len() != 34 || spk[0] != 0x52 {
        return 0;
    }
    tripwire_outputs(network)
        .iter()
        .zip(BITS)
        .filter(|(out, _)| out[..] == *spk)
        .fold(0, |acc, (_, bit)| acc | bit)
}

/// The lengths a block verified under `flags` trips by spending their
/// outputs: those whose key type `flags` verifies, while the tripwire and
/// P2MR are active. Before that an output may be spendable without a
/// signature.
pub fn trippable(flags: &ScriptVerifyFlags) -> u8 {
    if !flags.tripwire_active || !flags.p2mr_active {
        return 0;
    }
    let mut mask = TRIPPED_32;
    if flags.bkcurves_active {
        mask |= TRIPPED_48 | TRIPPED_64;
    }
    if flags.checkshrincs_active {
        mask |= TRIPPED_49;
    }
    mask
}

/// The tripwire outputs a block can trip with, from [`trippable`]. Checking an output costs one comparison when nothing can
/// trip, as on every network where the tripwire is not active.
#[derive(Clone, Copy, Debug)]
pub struct Tripwires {
    network: Network,
    trippable: u8,
}

impl Tripwires {
    /// No output trips anything.
    pub const NONE: Self = Self {
        network: Network::Bitcoin,
        trippable: 0,
    };

    /// The outputs a block on `network` verified under `flags` trips with.
    pub fn new(network: Network, flags: &ScriptVerifyFlags) -> Self {
        Self {
            network,
            trippable: trippable(flags),
        }
    }

    /// The lengths that spending an output with `spk` trips.
    #[inline]
    pub fn trips(&self, spk: &[u8]) -> u8 {
        if self.trippable == 0 {
            return 0;
        }
        spk_trips(self.network, spk) & self.trippable
    }
}

/// Whether an input of `tx` spends through a tapscript that contains
/// OP_TRIPWIRE, so that whether it is valid depends on the tripped lengths
/// of the block it is in: the second-to-last witness element, after any
/// annex, as tapscript would run it. Over-approximates: any witness of
/// that shape counts, whatever its prevout.
pub fn spends_tripwire_script(tx: &bitcoin::Transaction) -> bool {
    tx.input.iter().any(|input| {
        let w = &input.witness;
        let mut n = w.len();
        if n >= 2 && w.nth(n - 1).and_then(|a| a.first()) == Some(&0x50) {
            n -= 1;
        }
        let Some(script) = n.checked_sub(2).and_then(|i| w.nth(i)) else {
            return false;
        };
        matches!(
            tapscript_scan(bitcoin::Script::from_bytes(script), true, true),
            TapscriptScan::Run {
                tripwire_script: true,
                ..
            }
        )
    })
}
