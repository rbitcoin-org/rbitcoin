//! bip-tripwire (draft): the tripwire leaves, and which tripwires a block
//! trips by spending them.
//!
//! There are four tripwires, one per signature opcode family and key length:
//! SIG32, SIG48 and SIG64, the tapscripts `<K_T> OP_CHECKSIG`, and SHRINCS,
//! `<K_T> OP_CHECKSHRINCS`. The keys are NUMS keys on every network but
//! regtest, where they have known secrets so that software can test a trip. A
//! block with a script-path spend of that leaf, in any P2TR tree or, while
//! P2MR is active, any P2MR tree, trips that tripwire for its descendants,
//! once the tripwire is trippable: SIG32 while the draft is active, SIG48 and
//! SIG64 also need the bk key draft, and SHRINCS needs OP_CHECKSHRINCS. Whether
//! a block trips is decided from the outputs it spends and its witnesses,
//! without running scripts.

use std::sync::OnceLock;

use bitcoin::hex::FromHex;
use bitcoin::script::{Builder, ScriptBuf};
use bitcoin::{Network, Witness};

use crate::block::ScriptVerifyFlags;
use crate::script::interpreter::{
    tapscript_scan, TapscriptScan, OP_CHECKSHRINCS, TRIPPED_SHRINCS, TRIPPED_SIG32, TRIPPED_SIG48,
    TRIPPED_SIG64,
};
use crate::script::p2tr::TAPSCRIPT_LEAF;

/// The tripwire keys of every network but regtest, for SIG32, SIG48, SIG64
/// and SHRINCS (bip-tripwire, Tripwire keys and scripts).
const NUMS_KEYS: [&str; 4] = [
    "9a061feaca9b4b871d057ab0faa9498036410edcc9716436aaf126748476c1e0",
    "5d5827a4f42bd7fd0c751fcadad2eb7450064f4085e25e0f24ab9b60ab05b6199c751ccaaa95c3002c2f49b276cfe6de",
    "7d7e6780a3683204a4ae1c857c93c4723426e7ec5d0433eff498c56e2fc78f0d325f4c2acb0578d2c55624f1ab1562b6616114fb16e3ca745e566ea061b641cd",
    "302bb808785e6f2338075ebb3f793a626017e5dfe11e3c22c8320d65b7de3ae48858e0954222bf9decaf16767feb37d0",
];

/// The regtest tripwire keys, whose secrets bip-tripwire gives.
const REGTEST_KEYS: [&str; 4] = [
    "5fd158775c70d081ac7712dce6941e860ca29724bf8cc24a44ecd7fe820f72de",
    "ef44268191054c8dcf1cd2ac00d9e4bae7be2938f890d96b8ed95c939cd9b683aabbd546d457221df4de0956dff328f5",
    "1add6d5a73bad5bbaaf8eeebb81aa495e8e4820ee994fa877a395b4133545e50df2d771c654f30932061d01abbef739b9ce8a4374b5a889279d69e825c9e1d72",
    "f1aef3238f16f51b649e61222864501f094c636e1ed3f7b8e072a063ca562eff63732f3aa4689c27affc655c93900cae",
];

/// The tripped-tripwire bit of each leaf, in key order.
const BITS: [u8; 4] = [TRIPPED_SIG32, TRIPPED_SIG48, TRIPPED_SIG64, TRIPPED_SHRINCS];

fn leaves_of(keys: &[&str; 4]) -> [ScriptBuf; 4] {
    let mut bits = BITS.iter();
    keys.map(|hex| {
        let key = Vec::<u8>::from_hex(hex).expect("tripwire key hex");
        let op = if bits.next() == Some(&TRIPPED_SHRINCS) {
            OP_CHECKSHRINCS.into()
        } else {
            bitcoin::opcodes::all::OP_CHECKSIG
        };
        let push = bitcoin::script::PushBytesBuf::try_from(key).expect("tripwire key size");
        Builder::new()
            .push_slice(&push)
            .push_opcode(op)
            .into_script()
    })
}

/// The four tripwire leaves of `network`, for SIG32, SIG48, SIG64 and SHRINCS.
#[doc(hidden)]
pub fn tripwire_leaves(network: Network) -> &'static [ScriptBuf; 4] {
    static NUMS: OnceLock<[ScriptBuf; 4]> = OnceLock::new();
    static REGTEST: OnceLock<[ScriptBuf; 4]> = OnceLock::new();
    match network {
        Network::Regtest => REGTEST.get_or_init(|| leaves_of(&REGTEST_KEYS)),
        _ => NUMS.get_or_init(|| leaves_of(&NUMS_KEYS)),
    }
}

/// The tripwires a block verified under `flags` can trip: those whose key type
/// `flags` verifies, while the tripwire is active. Before that the key takes
/// any signature, so spending its leaf proves nothing.
#[doc(hidden)]
pub fn trippable(flags: &ScriptVerifyFlags) -> u8 {
    if !flags.tripwire_active {
        return 0;
    }
    let mut mask = TRIPPED_SIG32;
    if flags.bkcurves_active {
        mask |= TRIPPED_SIG48 | TRIPPED_SIG64;
    }
    if flags.checkshrincs_active {
        mask |= TRIPPED_SHRINCS;
    }
    mask
}

/// What a block can trip, from [`trippable`]. Checking an input costs one
/// comparison when nothing can trip, as on every network where the tripwire
/// is not active.
#[derive(Clone, Copy, Debug)]
pub struct Tripwires {
    network: Network,
    trippable: u8,
    p2mr: bool,
}

impl Tripwires {
    /// No input trips anything.
    pub const NONE: Self = Self {
        network: Network::Bitcoin,
        trippable: 0,
        p2mr: false,
    };

    /// What a block on `network` verified under `flags` trips.
    pub fn new(network: Network, flags: &ScriptVerifyFlags) -> Self {
        Self::with(network, trippable(flags), flags.p2mr_active)
    }

    /// The `trippable` tripwires of `network`, with P2MR spends counting when
    /// `p2mr`.
    #[doc(hidden)]
    pub fn with(network: Network, trippable: u8, p2mr: bool) -> Self {
        Self {
            network,
            trippable,
            p2mr,
        }
    }

    /// The tripwires an input with `witness` trips when it spends an output
    /// with `spk`: a tapscript spend of a tripwire leaf, through a P2TR or
    /// (while P2MR is active) a P2MR output. In a valid block that leaf
    /// verified a signature under the tripwire key.
    #[inline]
    pub fn trips(&self, spk: &[u8], witness: &Witness) -> u8 {
        if self.trippable == 0 {
            return 0;
        }
        let program =
            spk.len() == 34 && spk[1] == 0x20 && (spk[0] == 0x51 || (self.p2mr && spk[0] == 0x52));
        if !program {
            return 0;
        }
        let mut n = witness.len();
        if n >= 2 && witness.nth(n - 1).and_then(|a| a.first()) == Some(&0x50) {
            n -= 1;
        }
        if n < 2 {
            return 0;
        }
        let tapscript = witness
            .nth(n - 1)
            .and_then(|c| c.first())
            .is_some_and(|c| c & 0xfe == TAPSCRIPT_LEAF);
        let Some(leaf) = witness.nth(n - 2).filter(|_| tapscript) else {
            return 0;
        };
        tripwire_leaves(self.network)
            .iter()
            .zip(BITS)
            .filter(|(l, bit)| self.trippable & bit != 0 && l.as_bytes() == leaf)
            .fold(0, |acc, (_, bit)| acc | bit)
    }
}

/// Whether an input of `tx` spends through a tapscript that contains
/// OP_TRIPSIG or OP_TRIPSHRINCS, so that whether it is valid depends on the tripped tripwires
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
