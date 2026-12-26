//! Process-keyed SipHash-2-4 hashers for txids and outpoints, plus the wave
//! `txid → (fk, body_range)` map.

use bitcoin_hashes::siphash24;
use bitcoin_hashes::HashEngine as _;
use rbitcoin_primitives::Fk;
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::sync::OnceLock;

/// Process-wide random 128-bit SipHash key seeded once per process from
/// `std::collections::hash_map::RandomState` so attacker-crafted txids or
/// outpoints cannot force `O(N^2)` bucket collisions in block-check maps.
fn sip_key() -> (u64, u64) {
    static KEY: OnceLock<(u64, u64)> = OnceLock::new();
    *KEY.get_or_init(|| {
        let k0 = BuildHasher::hash_one(&RandomState::new(), 0u64);
        let k1 = BuildHasher::hash_one(&RandomState::new(), 1u64);
        (k0, k1)
    })
}

fn new_engine() -> siphash24::HashEngine {
    let (k0, k1) = sip_key();
    siphash24::HashEngine::with_keys(k0, k1)
}

/// Process-keyed SipHash-2-4 hasher for `[u8; 32]` txids.
#[derive(Clone)]
pub struct TxidHasher(siphash24::HashEngine);

impl Default for TxidHasher {
    #[inline]
    fn default() -> Self {
        Self(new_engine())
    }
}

impl Hasher for TxidHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0.input(bytes);
    }

    #[inline]
    fn finish(&self) -> u64 {
        siphash24::Hash::from_engine_to_u64(self.0.clone())
    }
}

/// Process-keyed SipHash-2-4 hasher for `(txid, vout)` and `(u64, u32)` keys.
#[derive(Clone)]
pub struct OutPointHasher(siphash24::HashEngine);

impl Default for OutPointHasher {
    #[inline]
    fn default() -> Self {
        Self(new_engine())
    }
}

impl Hasher for OutPointHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0.input(bytes);
    }

    #[inline]
    fn finish(&self) -> u64 {
        siphash24::Hash::from_engine_to_u64(self.0.clone())
    }
}

/// `(txid, vout)` set using process-keyed SipHash-2-4 (see [`OutPointHasher`]).
pub type OutPointSet =
    std::collections::HashSet<([u8; 32], u32), BuildHasherDefault<OutPointHasher>>;

/// Immutable `txid → (create_fk, body_range)` for one resolve wave.
pub type IdMap = HashMap<[u8; 32], (Fk, (u64, u64)), BuildHasherDefault<TxidHasher>>;

/// Confirm-hot `txid → V` using process-keyed SipHash-2-4.
pub type TxidMap<V> = HashMap<[u8; 32], V, BuildHasherDefault<TxidHasher>>;

/// Confirm-hot txid set using process-keyed SipHash-2-4.
pub type TxidSet = std::collections::HashSet<[u8; 32], BuildHasherDefault<TxidHasher>>;
