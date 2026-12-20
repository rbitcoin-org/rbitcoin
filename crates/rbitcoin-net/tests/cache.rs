use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, CompactTarget, Transaction, TxMerkleNode};

use rbitcoin_net::cache::*;

#[test]
fn default_body_depth_is_compact_serve_window() {
    assert_eq!(DEFAULT_BODY_DEPTH, 16);
}

fn block_at(prev: BlockHash, nonce: u32) -> Block {
    let header = Header {
        version: Version::from_consensus(4),
        prev_blockhash: prev,
        merkle_root: TxMerkleNode::from_byte_array([0; 32]),
        time: 1,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce,
    };
    Block {
        header,
        txdata: vec![Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        }],
    }
}

#[test]
fn replacing_the_tip_drops_the_block_already_at_that_height() {
    let cache = BlockCache::with_body_depth(16);
    let genesis = block_at(BlockHash::from_byte_array([0; 32]), 1);
    cache.push_best(0, genesis.clone());
    let first = block_at(genesis.block_hash(), 2);
    cache.push_best(1, first);
    let replacement = block_at(genesis.block_hash(), 3);
    cache.push_best(1, replacement.clone());
    assert_eq!(cache.hash_at_height(0), Some(genesis.block_hash()));
    assert_eq!(cache.hash_at_height(1), Some(replacement.block_hash()));
    assert_eq!(cache.hash_at_height(2), None);
}

/// Each `stage_servable` adds an owner. `release_servable` gives one up and
/// the body goes with the last. `drop_servable` drops it for every owner,
/// and a release or drop for that staging does not touch the next one.
#[test]
fn staged_body_goes_with_its_last_owner() {
    let cache = BlockCache::with_body_depth(16);
    let block = block_at(BlockHash::from_byte_array([0; 32]), 1);
    let hash = block.block_hash();
    let first = cache.stage_servable(block.clone());
    assert_eq!(cache.stage_servable(block.clone()), first, "same staging");
    cache.release_servable(&hash, first);
    assert!(cache.has_servable(&hash), "one owner left");
    cache.release_servable(&hash, first);
    assert!(!cache.has_servable(&hash), "gone with the last owner");

    let dropped = cache.stage_servable(block.clone());
    cache.stage_servable(block.clone());
    cache.drop_servable(&hash);
    assert!(!cache.has_servable(&hash), "drop is for every owner");
    let next = cache.stage_servable(block);
    assert_ne!(next, dropped);
    cache.release_servable(&hash, dropped);
    assert!(
        cache.has_servable(&hash),
        "an old release leaves the new staging"
    );
    cache.drop_staging(&hash, dropped);
    assert!(
        cache.has_servable(&hash),
        "an old drop leaves the new staging"
    );
    cache.drop_staging(&hash, next);
    assert!(
        !cache.has_servable(&hash),
        "its own drop is for every owner"
    );
}
