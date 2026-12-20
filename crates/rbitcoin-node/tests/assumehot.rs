use bitcoin::hashes::Hash;
use bitcoin::{
    absolute, transaction, Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use rbitcoin_consensus::{mine_regtest_paying_bits, ChainParams, Milestone};
use rbitcoin_node::config::NodeConfig;
use rbitcoin_node::run_node;
use rbitcoin_primitives::{Fk, Height};
use rbitcoin_query::{accept_and_connect_block, expected_next_bits, Query};
use rbitcoin_store::input::InputEdge;
use rbitcoin_store::testutil::{copy_store_tree, TempDir};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Heights 0..=110 on regtest. Coinbases pay a P2WSH of `OP_TRUE`.
///
/// Height 101 was mined twice with the same txs: block A, then a reorg to
/// block B. So `spend` (the height-1 coinbase, spent with a witness into
/// P2WPKH, P2TR, `OP_RETURN`, and P2WSH outputs) is stored at two creates,
/// one under each header. Height 102 spends `spend:3`. It is below the six
/// blocks open revalidates, so only the walk reads it.
struct Source {
    datadir: TempDir,
    blocks: Vec<Block>,
    spend: Transaction,
    /// Header fk of each best-chain height.
    header_fk: Vec<u64>,
    /// Block A at 101, off the best chain.
    side_fk: u64,
    /// `spend`'s create under block A and under block B.
    spend_side: u64,
    spend_main: u64,
}

const SPEND_HEIGHT: u32 = 101;
const CHILD_HEIGHT: u32 = 102;
const TIP: u32 = 110;

fn op_true_p2wsh() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(&[rbitcoin_primitives::OP_TRUE]))
}

fn op_true_input(previous_output: OutPoint) -> TxIn {
    let mut witness = Witness::new();
    witness.push([rbitcoin_primitives::OP_TRUE]);
    TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness,
    }
}

fn spend_of(coinbase: &Transaction) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![op_true_input(OutPoint::new(coinbase.compute_txid(), 0))],
        output: vec![
            TxOut {
                value: Amount::from_sat(20_0000_0000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [7u8; 20],
                )),
            },
            TxOut {
                value: Amount::from_sat(29_0000_0000),
                script_pubkey: ScriptBuf::new_p2tr_tweaked(
                    bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
                        bitcoin::XOnlyPublicKey::from_slice(&[
                            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95,
                            0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
                            0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
                        ])
                        .unwrap(),
                    ),
                ),
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([0xab; 12]),
            },
            TxOut {
                value: Amount::from_sat(5000_0000),
                script_pubkey: op_true_p2wsh(),
            },
        ],
    }
}

fn child_of(spend: &Transaction) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![op_true_input(OutPoint::new(spend.compute_txid(), 3))],
        output: vec![TxOut {
            value: Amount::from_sat(4000_0000),
            script_pubkey: op_true_p2wsh(),
        }],
    }
}

/// Built once per test process. A static is never dropped, so its
/// `assumehot-src` directory outlives the process, as other shared
/// fixtures in this repo do; each test adopts a copy of it.
fn source() -> &'static Source {
    static SOURCE: OnceLock<Source> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let datadir = TempDir::labeled("assumehot-src").unwrap();
        let params = ChainParams::regtest();
        let q = Query::open_or_create_tiny(datadir.join("store")).unwrap();
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        accept_and_connect_block(&q, &params, Height(0), &genesis, Milestone::NONE).unwrap();
        let mine = |prev: &Block, h: u32, dt: u32, extra: Vec<Transaction>| {
            let time = prev.header.time + dt;
            let bits = expected_next_bits(&q, &params, Height(h), time).unwrap();
            mine_regtest_paying_bits(prev.block_hash(), time, h, op_true_p2wsh(), extra, bits)
        };
        let mut blocks = vec![genesis];
        let mut spend = None;
        let mut side_hash = None;
        for h in 1..=TIP {
            let extra = match h {
                SPEND_HEIGHT => {
                    let tx = spend_of(&blocks[1].txdata[0]);
                    spend = Some(tx.clone());
                    vec![tx]
                }
                CHILD_HEIGHT => vec![child_of(spend.as_ref().unwrap())],
                _ => Vec::new(),
            };
            if h == SPEND_HEIGHT {
                let side = mine(blocks.last().unwrap(), h, 600, extra.clone());
                accept_and_connect_block(&q, &params, Height(h), &side, Milestone::NONE).unwrap();
                q.disconnect_tip().unwrap();
                side_hash = Some(side.block_hash().to_byte_array());
            }
            let b = mine(blocks.last().unwrap(), h, 601, extra);
            accept_and_connect_block(&q, &params, Height(h), &b, Milestone::NONE).unwrap();
            blocks.push(b);
        }
        let fk_of = |hash: [u8; 32]| q.get_header_by_hash(&hash).unwrap().unwrap().0 .0;
        let header_fk: Vec<u64> = blocks
            .iter()
            .map(|b| fk_of(b.block_hash().to_byte_array()))
            .collect();
        let side_fk = fk_of(side_hash.unwrap());
        let first = |fk: u64| {
            q.store()
                .header_txs
                .get_range(Fk(fk))
                .unwrap()
                .unwrap()
                .0
                 .0
        };
        let spend_side = first(side_fk) + 1;
        let spend_main = first(header_fk[SPEND_HEIGHT as usize]) + 1;
        q.flush().unwrap();
        drop(q);
        Source {
            datadir,
            blocks,
            spend: spend.unwrap(),
            header_fk,
            side_fk,
            spend_side,
            spend_main,
        }
    })
}

fn hash_at(h: u32) -> [u8; 32] {
    source().blocks[h as usize].block_hash().to_byte_array()
}

fn display(hash: [u8; 32]) -> String {
    bitcoin::BlockHash::from_byte_array(hash).to_string()
}

/// A fresh datadir holding only a copy of `src`'s `store/`.
fn copy_store_from(src: &Path, label: &str) -> TempDir {
    let dst = TempDir::labeled(label).unwrap();
    copy_store_tree(&src.join("store"), &dst.join("store"));
    dst
}

fn copy_datadir(label: &str) -> TempDir {
    copy_store_from(&source().datadir, label)
}

fn adopting(datadir: &Path, hash: [u8; 32]) -> NodeConfig {
    let mut cfg = NodeConfig::default()
        .with_datadir(datadir)
        .with_network(rbitcoin_primitives::Network::Regtest)
        .with_tiny_heads();
    cfg.assumehot = Some(hash);
    cfg
}

fn plain(datadir: &Path) -> NodeConfig {
    let mut cfg = adopting(datadir, [0; 32]);
    cfg.assumehot = None;
    cfg
}

fn refused(cfg: NodeConfig) -> String {
    match run_node(cfg) {
        Ok(_) => panic!("the start did not refuse"),
        Err(e) => e.to_string(),
    }
}

fn refusal(datadir: &Path, hash: [u8; 32]) -> String {
    refused(adopting(datadir, hash))
}

fn secret(datadir: &Path) -> Vec<u8> {
    std::fs::read(datadir.join("store/store.secret")).unwrap()
}

/// A refusal before anything is written: no marker, the copied secret.
fn assert_untouched(datadir: &Path) {
    assert_untouched_but(datadir, &[]);
}

/// [`assert_untouched`], for a copy whose `changed` files the test wrote.
fn assert_untouched_but(datadir: &Path, changed: &[&str]) {
    assert!(!datadir.join("store/assumehot").exists());
    assert_eq!(secret(datadir), secret(&source().datadir));
    // The reset deletes the derived files the copy came with, and rebuilds
    // some (`strong_tx.body`, `header.head`) with other bytes.
    for entry in std::fs::read_dir(source().datadir.join("store")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let kept = name.to_str().is_some_and(|n| {
            rbitcoin_store::assumehot::CHECKED
                .iter()
                .any(|(c, _)| *c == n)
                || n == "spent.body"
        });
        if kept {
            continue;
        }
        let path = datadir.join("store").join(&name);
        let shown = name.to_string_lossy();
        assert!(path.exists(), "{shown} is gone");
        let changed = name.to_str().is_some_and(|n| changed.contains(&n));
        if entry.file_type().unwrap().is_file() && !changed {
            assert!(
                std::fs::read(&path).unwrap() == std::fs::read(entry.path()).unwrap(),
                "{shown} changed"
            );
        }
    }
}

/// Every file under `store/`, by path, with its bytes.
fn store_files(datadir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut dirs = vec![datadir.join("store")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

fn assert_serves_source_through(q: &Query, through: u32) {
    for h in 0..=through {
        let got = q.reconstruct_block_at_height(Height(h)).unwrap();
        assert_eq!(
            bitcoin::consensus::serialize(&got),
            bitcoin::consensus::serialize(&source().blocks[h as usize]),
            "block at height {h}"
        );
    }
}

/// Overwrite bytes of `store/<name>` at `offset`.
fn patch(datadir: &Path, name: &str, offset: u64, bytes: &[u8]) {
    let path = datadir.join("store").join(name);
    let mut raw = std::fs::read(&path).unwrap();
    let at = offset as usize;
    raw[at..at + bytes.len()].copy_from_slice(bytes);
    std::fs::write(&path, raw).unwrap();
}

/// Replace the one occurrence of `from` in `store/<name>`.
fn patch_unique(datadir: &Path, name: &str, from: &[u8], to: &[u8]) {
    let raw = std::fs::read(datadir.join("store").join(name)).unwrap();
    let hits: Vec<usize> = (0..=raw.len() - from.len())
        .filter(|&i| raw[i..i + from.len()] == *from)
        .collect();
    assert_eq!(hits.len(), 1, "{name} holds the pattern once");
    patch(datadir, name, hits[0] as u64, to);
}

const TABLE_HEADER: u64 = 16;
const RECORD: u64 = 88;
const NONCE_AT: u64 = 20;
const HASH_AT: u64 = 56;

fn header_at(fk: u64, field: u64) -> u64 {
    TABLE_HEADER + (fk - 1) * RECORD + field
}

fn txid_row(fk: u64) -> u64 {
    TABLE_HEADER + (fk - 1) * 32
}

/// Drop the last row of a `header_txs` column: its logical length shrinks.
fn drop_last_row(datadir: &Path, name: &str) {
    let raw = std::fs::read(datadir.join("store").join(name)).unwrap();
    let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    patch(datadir, name, 8, &(len - 8).to_le_bytes());
}

/// An operator copies a stopped node's `store/`, adopts it through a block
/// nine below the copy's tip (a side branch deep enough for the fourth skip
/// pointer, beside block A at the same height), restarts with the flag
/// still set, and then names blocks the adopted chain does not hold.
#[test]
fn adopted_copy_serves_the_chain_under_its_own_secret() {
    let src = source();
    let dst = copy_datadir("assumehot-adopt");
    let named = SPEND_HEIGHT;
    let handle = run_node(adopting(&dst, hash_at(named))).expect("adopt");
    let q = &handle.query;

    assert_ne!(
        secret(&dst),
        secret(&src.datadir),
        "the copied secret is replaced"
    );
    for gone in [
        "assumehot",
        "store.secret.old",
        "store.secret.next",
        "assumehot.ahead",
    ] {
        assert!(!dst.join("store").join(gone).exists(), "{gone}");
    }
    assert!(
        dst.join("assumehot.nonce").exists(),
        "store/assumehot.done names it"
    );
    assert!(dst.join("store/assumehot.done").exists());

    assert_eq!(
        q.tip_height(),
        Some(Height(named)),
        "confirmed[] is cut at the named block"
    );
    assert_serves_source_through(q, named);

    let spend_txid = src.spend.compute_txid().to_byte_array();
    assert!(
        q.get_tx_by_txid(&spend_txid).unwrap().is_some(),
        "tx.head rebuilt under the new key"
    );
    let cb1 = src.blocks[1].txdata[0].compute_txid().to_byte_array();
    assert_eq!(
        q.spenders(&cb1, 0).unwrap().len(),
        1,
        "the replay wrote the spend"
    );
    assert!(
        q.spenders(&spend_txid, 3).unwrap().is_empty(),
        "the child is above the cut"
    );
    let above = src.blocks[TIP as usize].block_hash().to_byte_array();
    assert!(
        q.is_block_archived(&above).unwrap(),
        "the blocks above the named one stay as a checked side branch"
    );
    handle.shutdown().unwrap();

    let again = run_node(adopting(&dst, hash_at(named))).expect("restart with the flag kept");
    assert_eq!(again.query.tip_height(), Some(Height(named)));
    again.shutdown().unwrap();

    let adopted = format!("this datadir adopted {}", display(hash_at(named)));
    for other in [[9u8; 32], hash_at(named - 1), hash_at(TIP)] {
        let why = refusal(&dst, other);
        assert!(why.contains(&adopted), "{why}");
    }
}

/// A crash between a chunk's ahead image and its stem write resumes there.
/// Running the XOR over `txout.body` again would undo it.
#[test]
fn rekey_resumes_after_a_stop_in_the_second_stem() {
    let dst = copy_datadir("assumehot-resume");
    rbitcoin_store::assumehot::stop_rekey_after_ahead_for_test(true);
    let first = run_node(adopting(&dst, hash_at(TIP))).expect_err("stopped in the re-key");
    assert!(first.to_string().contains("test stop"), "{first}");
    assert!(dst.join("store/store.secret.old").exists());
    assert!(
        !dst.join("store/store.secret").exists(),
        "no release opens it halfway"
    );

    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("resume");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP)));
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
}

/// A stem linked during a stop mid-re-key: the resumed re-key would write
/// through the link, so it refuses until the link is gone.
#[test]
fn a_resumed_rekey_refuses_a_stem_linked_since_the_stop() {
    let dst = copy_datadir("assumehot-resume-link");
    rbitcoin_store::assumehot::stop_rekey_after_ahead_for_test(true);
    run_node(adopting(&dst, hash_at(TIP))).expect_err("stopped in the re-key");

    let backup = TempDir::labeled("assumehot-resume-link-backup").unwrap();
    let stem = dst.join("store/seqsigwit.body");
    let before = std::fs::read(&stem).unwrap();
    std::fs::hard_link(&stem, backup.join("seqsigwit.body")).unwrap();
    let why = refusal(&dst, hash_at(TIP));
    assert!(
        why.contains("seqsigwit.body") && why.contains("link"),
        "{why}"
    );
    assert_eq!(
        std::fs::read(backup.join("seqsigwit.body")).unwrap(),
        before
    );

    std::fs::remove_file(backup.join("seqsigwit.body")).unwrap();
    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("resume");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP)));
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
}

/// A stop mid-adoption leaves `store/assumehot`. Only the same flag, in the
/// datadir that started it, may carry on from it.
#[test]
fn a_running_adoption_resumes_only_with_its_flag_in_its_datadir() {
    let dst = copy_datadir("assumehot-flagless");
    rbitcoin_store::assumehot::stop_rekey_after_ahead_for_test(false);
    run_node(adopting(&dst, hash_at(TIP))).expect_err("stopped in the re-key");

    let why = refused(plain(&dst));
    assert!(
        why.contains(&format!("--assumehot {}", display(hash_at(TIP)))),
        "{why}"
    );

    let cold_dir = TempDir::labeled("assumehot-flagless-cold").unwrap();
    let mut cold = adopting(&dst, hash_at(TIP));
    cold.datadir.cold = Some(cold_dir.path().to_path_buf());
    let why = refused(cold);
    assert!(why.contains("--datadir-cold"), "{why}");

    // The half-adopted store/, copied out: its marker is not this datadir's.
    let copied = copy_store_from(&dst, "assumehot-flagless-copy");
    let why = refusal(&copied, hash_at(TIP));
    assert!(why.contains("not started in this datadir"), "{why}");
    let why = refused(plain(&copied));
    assert!(why.contains("not started in this datadir"), "{why}");

    let nonce = std::fs::read(dst.join("assumehot.nonce")).unwrap();
    std::fs::write(dst.join("assumehot.nonce"), &nonce[..8]).unwrap();
    let why = refusal(&dst, hash_at(TIP));
    assert!(
        why.contains("assumehot.nonce") && why.contains("damaged"),
        "{why}"
    );
    std::fs::write(dst.join("assumehot.nonce"), &nonce).unwrap();

    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("resume");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP)));
    handle.shutdown().unwrap();
}

/// A datadir that started on its own is refused with the flag. A copy of
/// only an adopted node's `store/` is adopted again under a fresh secret,
/// and one started once without the flag does not read as adopted.
#[test]
fn copies_of_started_datadirs() {
    let started = copy_datadir("assumehot-started");
    run_node(plain(&started))
        .expect("plain start")
        .shutdown()
        .unwrap();
    let why = refusal(&started, hash_at(TIP));
    assert!(why.contains("copy only store/"), "{why}");

    let adopted = copy_datadir("assumehot-adopted");
    run_node(adopting(&adopted, hash_at(TIP)))
        .expect("adopt")
        .shutdown()
        .unwrap();
    let store_only = copy_store_from(&adopted, "assumehot-adopted-store");
    run_node(adopting(&store_only, hash_at(TIP)))
        .expect("adopt the adopted store")
        .shutdown()
        .unwrap();
    assert_ne!(
        secret(&store_only),
        secret(&adopted),
        "a fresh secret, not the source's"
    );

    let started_copy = copy_store_from(&adopted, "assumehot-adopted-started");
    run_node(plain(&started_copy))
        .expect("plain start of the copy")
        .shutdown()
        .unwrap();
    let why = refusal(&started_copy, hash_at(TIP));
    assert!(why.contains("copy only store/"), "{why}");
}

/// Only the source's identity and pending state are refused beside
/// `store/`. A crash while writing the nonce leaves its temp file.
#[test]
fn adopts_beside_the_operators_own_files() {
    let dst = copy_datadir("assumehot-beside");
    std::fs::create_dir(dst.join("lost+found")).unwrap();
    std::fs::write(dst.join("api.log"), b"").unwrap();
    std::fs::write(dst.join("rpc.token"), b"token").unwrap();
    std::fs::write(dst.join("assumehot.nonce.tmp"), b"torn").unwrap();
    run_node(adopting(&dst, hash_at(TIP)))
        .expect("adopt beside the operator's files")
        .shutdown()
        .unwrap();

    for (name, dir) in [
        ("onion", true),
        ("i2p", true),
        ("mempool", true),
        ("peers", false),
    ] {
        let dst = copy_datadir("assumehot-identity");
        let path = dst.join(name);
        if dir {
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("source"), b"source state").unwrap();
        } else {
            std::fs::write(&path, b"source address book").unwrap();
        }
        let why = refusal(&dst, hash_at(TIP));
        assert!(
            why.contains("beside store/") && why.contains(name),
            "{name}: {why}"
        );
        assert_untouched(&dst);
    }
}

/// Past the re-key the secret is `store.secret.next`, so only the adoption
/// opens the store. A start after a crash at either end of that span
/// carries on without re-keying.
#[test]
fn a_store_mid_adoption_opens_only_for_the_adoption() {
    let dst = copy_datadir("assumehot-held");
    let fk = source().header_fk[49];
    let at = header_at(fk, NONCE_AT);
    let original = std::fs::read(dst.join("store/header.body")).unwrap()
        [at as usize..at as usize + 4]
        .to_vec();
    patch(&dst, "header.body", at, &[0xff; 4]);
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("does not hash to its stored hash"), "{why}");
    assert!(!dst.join("store/store.secret").exists());
    let next = std::fs::read(dst.join("store/store.secret.next")).unwrap();
    // Open rebuilds `tx.head/`; one that refuses must not have begun to.
    std::fs::remove_dir_all(dst.join("store/tx.head")).unwrap();
    let before = store_files(&dst);
    let why = match Query::open_or_create_tiny(dst.join("store")) {
        Ok(_) => panic!("an open that is not the adoption opened the store"),
        Err(e) => e.to_string(),
    };
    assert!(
        why.contains(&format!("--assumehot {}", display(hash_at(TIP)))) && why.contains("wipe"),
        "{why}"
    );
    assert!(
        store_files(&dst) == before,
        "the refused open wrote the store"
    );
    // A table opened alone checks before it writes too.
    let why = match rbitcoin_store::tx_table::TxTable::open_tiny(&dst.join("store")) {
        Ok(_) => panic!("a table opened alone opened the store"),
        Err(e) => e.to_string(),
    };
    assert!(why.contains("--assumehot"), "{why}");
    assert!(
        store_files(&dst) == before,
        "the refused table open wrote the store"
    );
    // A start without the flag refuses before it writes, even one asked to
    // rebuild the scripthash index.
    let mut cfg = plain(&dst);
    cfg.sh_force_rebuild = true;
    let why = refused(cfg);
    assert!(why.contains("--assumehot"), "{why}");
    assert!(
        store_files(&dst) == before,
        "the refused start wrote the store"
    );
    patch(&dst, "header.body", at, &original);

    // The marker moved to the walk before the re-key's files went.
    std::fs::write(
        dst.join("store/store.secret.old"),
        secret(&source().datadir),
    )
    .unwrap();
    std::fs::write(dst.join("store/assumehot.ahead"), b"left by the re-key").unwrap();
    // `finish` renamed the secret and stopped before the marker went.
    std::fs::rename(
        dst.join("store/store.secret.next"),
        dst.join("store/store.secret"),
    )
    .unwrap();
    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("carry on at the walk");
    assert_eq!(secret(&dst), next, "no second re-key");
    for gone in ["store.secret.old", "assumehot.ahead", "store.secret.next"] {
        assert!(!dst.join("store").join(gone).exists(), "{gone}");
    }
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
}

/// `finish` renamed `store.secret.next` to `store.secret` and stopped
/// before the marker, still at the replay, went. Only the adoption opens
/// that store, and its restart finishes without a second re-key.
#[test]
fn a_stop_in_the_finish_finishes_on_restart() {
    let dst = copy_datadir("assumehot-finish-stop");
    let fk = source().header_fk[49];
    let at = header_at(fk, NONCE_AT);
    let original = std::fs::read(dst.join("store/header.body")).unwrap()
        [at as usize..at as usize + 4]
        .to_vec();
    patch(&dst, "header.body", at, &[0xff; 4]);
    refusal(&dst, hash_at(TIP));
    patch(&dst, "header.body", at, &original);
    let store_dir = dst.join("store");
    let mut marker = rbitcoin_store::assumehot::Marker::load(&store_dir)
        .unwrap()
        .expect("the walk left the marker");
    marker.step = rbitcoin_store::assumehot::Step::Replay;
    marker.height = Some(TIP);
    marker.store(&store_dir).unwrap();
    std::fs::rename(
        store_dir.join("store.secret.next"),
        store_dir.join("store.secret"),
    )
    .unwrap();
    let next = secret(&dst);

    std::fs::remove_dir_all(store_dir.join("tx.head")).unwrap();
    let before = store_files(&dst);
    let why = match Query::open_or_create_tiny(&store_dir) {
        Ok(_) => panic!("an open that is not the adoption opened the store"),
        Err(e) => e.to_string(),
    };
    assert!(
        why.contains(&format!("--assumehot {}", display(hash_at(TIP)))),
        "{why}"
    );
    assert!(
        store_files(&dst) == before,
        "the refused open wrote the store"
    );

    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("finish the replay");
    assert_eq!(secret(&dst), next, "no second re-key");
    for gone in ["assumehot", "store.secret.next", "assumehot.seal"] {
        assert!(!store_dir.join(gone).exists(), "{gone}");
    }
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
}

/// Opening a FIFO for reading blocks until a writer comes. A copy can put
/// one at the marker's name, and every start reads the marker.
#[cfg(unix)]
#[test]
fn refuses_a_marker_that_is_not_a_file() {
    let dst = copy_datadir("assumehot-fifo");
    mkfifo(&dst.join("store/assumehot"));
    assert_not_a_file(refused_unblocked(plain(&dst)), "assumehot");
}

/// Make a FIFO at `path`. Opening one for reading blocks until a writer
/// comes, so a start that reads it without checking its type hangs.
#[cfg(unix)]
fn mkfifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo {}", path.display());
}

/// [`refused`], failing the test if the start blocks for 30 s.
#[cfg(unix)]
fn refused_unblocked(cfg: NodeConfig) -> String {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(
            run_node(cfg)
                .map(|h| h.shutdown())
                .err()
                .map(|e| e.to_string()),
        );
    });
    rx.recv_timeout(std::time::Duration::from_secs(30))
        .expect("the start blocked on a file it read")
        .expect("the start did not refuse")
}

#[cfg(unix)]
fn assert_not_a_file(why: String, name: &str) {
    assert!(
        why.contains(name) && why.contains("not a regular file"),
        "{name}: {why}"
    );
}

/// The torn-page restore reads `guard/class_c` before the type checks the
/// tables get.
#[cfg(unix)]
#[test]
fn refuses_a_class_c_mark_that_is_not_a_file() {
    let dst = copy_datadir("assumehot-fifo-class-c");
    let guard = dst.join("store/guard");
    std::fs::create_dir_all(&guard).unwrap();
    let _ = std::fs::remove_file(guard.join("class_c"));
    mkfifo(&guard.join("class_c"));
    assert_not_a_file(refused_unblocked(adopting(&dst, hash_at(TIP))), "class_c");
}

/// The named block is held to the copy's `tip_seal`.
#[cfg(unix)]
#[test]
fn refuses_a_tip_seal_that_is_not_a_file() {
    let dst = copy_datadir("assumehot-fifo-seal");
    let seal = dst.join("store/tip_seal");
    assert!(seal.exists(), "the source left no tip_seal");
    std::fs::remove_file(&seal).unwrap();
    mkfifo(&seal);
    assert_not_a_file(refused_unblocked(adopting(&dst, hash_at(TIP))), "tip_seal");
}

/// A datadir holding a marker, the nonce in `assumehot.nonce` beside it,
/// and the copied secret moved aside as the reset moves it.
#[cfg(unix)]
fn stopped_in_the_rekey(label: &str) -> (TempDir, [u8; 16]) {
    let dst = copy_datadir(label);
    let nonce = [0x6e; 16];
    std::fs::rename(
        dst.join("store/store.secret"),
        dst.join("store/store.secret.old"),
    )
    .unwrap();
    rbitcoin_store::assumehot::Marker {
        hash: hash_at(TIP),
        height: None,
        step: rbitcoin_store::assumehot::Step::Rekey,
        nonce,
    }
    .store(&dst.join("store"))
    .unwrap();
    (dst, nonce)
}

/// Every start that finds a marker reads the nonce beside `store/`.
#[cfg(unix)]
#[test]
fn refuses_a_nonce_that_is_not_a_file() {
    let (dst, _) = stopped_in_the_rekey("assumehot-fifo-nonce");
    mkfifo(&dst.join("assumehot.nonce"));
    assert_not_a_file(refused_unblocked(plain(&dst)), "assumehot.nonce");
}

/// A resumed re-key reads the new secret it wrote before the stop.
#[cfg(unix)]
#[test]
fn refuses_a_new_secret_that_is_not_a_file() {
    let (dst, nonce) = stopped_in_the_rekey("assumehot-fifo-secret");
    std::fs::write(dst.join("assumehot.nonce"), nonce).unwrap();
    mkfifo(&dst.join("store/store.secret.next"));
    assert_not_a_file(
        refused_unblocked(adopting(&dst, hash_at(TIP))),
        "store.secret.next",
    );
}

/// Files only an adoption writes, arriving with the copy, would steer the
/// re-key: a `.old` beside the secret reads as a finished rename.
#[test]
fn refuses_adoption_files_in_the_copy() {
    for name in ["store.secret.old", "store.secret.next", "assumehot.ahead"] {
        let dst = copy_datadir("assumehot-owned");
        std::fs::copy(dst.join("store/store.secret"), dst.join("store").join(name)).unwrap();
        let why = refusal(&dst, hash_at(TIP));
        assert!(why.contains(name), "{name}: {why}");
        assert_untouched(&dst);
    }
}

/// `cp -al`, `rsync --link-dest`, and `mklink /H` share files with the
/// source, and the re-key writes in place.
#[test]
fn refuses_a_store_that_shares_files_with_another() {
    let linked = copy_datadir("assumehot-hardlink");
    let elsewhere = TempDir::labeled("assumehot-hardlink-src").unwrap();
    std::fs::hard_link(
        linked.join("store/txout.body"),
        elsewhere.join("txout.body"),
    )
    .unwrap();
    let why = refusal(&linked, hash_at(TIP));
    assert!(why.contains("txout.body") && why.contains("link"), "{why}");
    assert_untouched(&linked);

    // `meta` is read, not written, but the adopted store keeps its inode.
    let linked = copy_datadir("assumehot-hardlink-meta");
    std::fs::hard_link(linked.join("store/meta"), elsewhere.join("meta")).unwrap();
    let why = refusal(&linked, hash_at(TIP));
    assert!(why.contains("meta") && why.contains("link"), "{why}");
    assert_untouched(&linked);

    // A `guard/class_c` restore writes a table the reset rebuilds.
    let linked = copy_datadir("assumehot-hardlink-guard");
    let strong = linked.join("store/strong_tx.body");
    let before = std::fs::read(&strong).unwrap();
    std::fs::hard_link(&strong, elsewhere.join("strong_tx.body")).unwrap();
    rbitcoin_store::page_guard::arm_store_group(
        &linked.join("store"),
        rbitcoin_store::page_guard::CLASS_C_MARK,
        &[("strong_tx.body", 0, &[0x5a; 4096])],
    )
    .unwrap();
    let why = refusal(&linked, hash_at(TIP));
    assert!(
        why.contains("strong_tx.body") && why.contains("link"),
        "{why}"
    );
    assert_eq!(
        std::fs::read(elsewhere.join("strong_tx.body")).unwrap(),
        before
    );
    assert_untouched(&linked);
}

/// The Class C writer marks only its own four tables. A copied mark that
/// names another file would have the restore create it, past the check that
/// refuses adoption files arriving with the copy.
#[test]
fn refuses_a_class_c_mark_naming_another_file() {
    for name in ["store.secret.old", "assumehot.ahead", "txout.body"] {
        let dst = copy_datadir("assumehot-guard-name");
        rbitcoin_store::page_guard::arm_store_group(
            &dst.join("store"),
            rbitcoin_store::page_guard::CLASS_C_MARK,
            &[(name, 0, &[0x5a; 4096])],
        )
        .unwrap();
        let before = std::fs::read(dst.join("store").join(name)).ok();
        let why = refusal(&dst, hash_at(TIP));
        assert!(
            why.contains(name) && why.contains("Class C"),
            "{name}: {why}"
        );
        assert_eq!(
            std::fs::read(dst.join("store").join(name)).ok(),
            before,
            "{name}"
        );
        assert_untouched(&dst);
    }
}

/// Symlinks in the copy would carry the restore's writes out of it.
#[cfg(unix)]
#[test]
fn refuses_a_store_that_links_out_of_itself() {
    // A mark naming a file under a symlinked directory would write, or
    // create, that file outside the copy.
    let linked = copy_datadir("assumehot-guard-escape");
    let outside = TempDir::labeled("assumehot-guard-outside").unwrap();
    std::os::unix::fs::symlink(outside.path(), linked.join("store/sub")).unwrap();
    rbitcoin_store::page_guard::arm_store_group(
        &linked.join("store"),
        rbitcoin_store::page_guard::CLASS_C_MARK,
        &[("sub/escape", 0, &[0x5a; 4096])],
    )
    .unwrap();
    let why = refusal(&linked, hash_at(TIP));
    assert!(why.contains("sub/escape"), "{why}");
    assert!(!outside.join("escape").exists());
    assert_untouched(&linked);

    // Restore removes the mark it read, here in another directory.
    let linked = copy_datadir("assumehot-guard-linked");
    let page = std::fs::read(linked.join("store/confirmed.body")).unwrap();
    let mut image = page[..page.len().min(4096)].to_vec();
    image.resize(4096, 0);
    rbitcoin_store::page_guard::arm_store_group(
        &linked.join("store"),
        rbitcoin_store::page_guard::CLASS_C_MARK,
        &[("confirmed.body", 0, &image)],
    )
    .unwrap();
    let moved = outside.join("guard");
    std::fs::rename(linked.join("store/guard"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, linked.join("store/guard")).unwrap();
    let why = refusal(&linked, hash_at(TIP));
    assert!(why.contains("guard") && why.contains("symlink"), "{why}");
    assert!(moved.join("class_c").exists());
    assert_untouched(&linked);

    let real = copy_datadir("assumehot-symlink-target");
    let dst = TempDir::labeled("assumehot-symlink").unwrap();
    std::os::unix::fs::symlink(real.join("store"), dst.join("store")).unwrap();
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("symlink"), "{why}");
    assert_untouched(&real);
}

/// A copy can bring a symlink at the temp name the marker's synced rename
/// writes first. The write replaces the link and never opens what it names.
#[cfg(unix)]
#[test]
fn a_link_at_a_temp_name_is_not_followed() {
    let outside = TempDir::labeled("assumehot-tmp-outside").unwrap();
    let target = outside.join("target");
    std::fs::write(&target, b"not the copy's").unwrap();

    let dst = copy_datadir("assumehot-tmp-marker");
    std::os::unix::fs::symlink(&target, dst.join("store/assumehot.tmp")).unwrap();
    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("adopt");
    handle.shutdown().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"not the copy's");
}

type Setup = fn(&Path) -> NodeConfig;

/// Each refusal a fresh start makes before it writes anything.
#[test]
fn refuses_what_it_cannot_adopt_before_writing() {
    let cases: [(&str, Setup, &str); 8] = [
        (
            "files beside store/",
            |d| {
                std::fs::write(d.join("peers"), b"source address book").unwrap();
                adopting(d, hash_at(TIP))
            },
            "beside store/",
        ),
        (
            "old schema",
            |d| {
                patch(d, "meta", 4, &29u16.to_le_bytes());
                adopting(d, hash_at(TIP))
            },
            "schema 29",
        ),
        (
            "pruned",
            |d| {
                std::fs::write(d.join("store/seqsigwit.prune"), 0u32.to_le_bytes()).unwrap();
                adopting(d, hash_at(TIP))
            },
            "pruned",
        ),
        (
            "short table",
            |d| {
                // Below the published length (tables are preallocated past it).
                let path = d.join("store/input.body");
                let raw = std::fs::read(&path).unwrap();
                let logical = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(logical - 8)
                    .unwrap();
                adopting(d, hash_at(TIP))
            },
            "The copy is short",
        ),
        (
            "wrong table kind",
            |d| {
                // A valid header of another table: `TableFile::open` would
                // refuse it only after the reset.
                let kind = rbitcoin_primitives::TableKind::TxidBody.as_u16();
                patch(d, "txout.body", 6, &kind.to_le_bytes());
                adopting(d, hash_at(TIP))
            },
            "txout.body is a table of kind 14",
        ),
        (
            "spent.body of another kind",
            |d| {
                // Its header may name more than the file holds (open
                // zero-extends), but it must be a spent table's header.
                let kind = rbitcoin_primitives::TableKind::TxidBody.as_u16();
                patch(d, "spent.body", 6, &kind.to_le_bytes());
                adopting(d, hash_at(TIP))
            },
            "spent.body is a table of kind 14",
        ),
        (
            "missing spent.body",
            |d| {
                std::fs::remove_file(d.join("store/spent.body")).unwrap();
                adopting(d, hash_at(TIP))
            },
            "spent.body",
        ),
        (
            "unknown hash",
            |d| adopting(d, [3u8; 32]),
            "is not on the copy's best chain",
        ),
    ];
    for (what, setup, says) in cases {
        let dst = copy_datadir("assumehot-refuse");
        let why = match run_node(setup(&dst)) {
            Ok(_) => panic!("{what}: the start did not refuse"),
            Err(e) => e.to_string(),
        };
        assert!(why.contains(says), "{what}: {why}");
        assert_untouched(&dst);
    }
    let dst = copy_datadir("assumehot-refuse-cold");
    let cold_dir = TempDir::labeled("assumehot-refuse-cold-dir").unwrap();
    let mut cold = adopting(&dst, hash_at(TIP));
    cold.datadir.cold = Some(cold_dir.path().to_path_buf());
    let why = refused(cold);
    assert!(why.contains("--datadir-cold"), "{why}");
    assert_untouched(&dst);
}

/// The walk only reads, so a start may name another block until the walk
/// has recorded a height.
#[test]
fn a_new_hash_is_taken_while_the_walk_has_not_finished() {
    let dst = copy_datadir("assumehot-rename");
    let row = txid_row(51) as usize;
    let original = std::fs::read(dst.join("store/txid.body")).unwrap()[row..row + 32].to_vec();
    patch(&dst, "txid.body", row as u64, &[0x55; 32]);
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("txid.body row"), "{why}");
    patch(&dst, "txid.body", row as u64, &original);

    let handle = run_node(adopting(&dst, hash_at(TIP - 1))).expect("a new hash at the walk");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP - 1)));
    handle.shutdown().unwrap();
}

/// Below the six blocks open revalidates, so the walk is what sees it.
#[test]
fn refuses_a_txid_row_the_block_does_not_hash_to() {
    let dst = copy_datadir("assumehot-txid");
    patch(&dst, "txid.body", txid_row(51), &[0x55; 32]);
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("txid.body row"), "{why}");
}

#[test]
fn refuses_a_header_whose_fields_do_not_hash_to_its_stored_hash() {
    let dst = copy_datadir("assumehot-header");
    let fk = source().header_fk[49];
    patch(&dst, "header.body", header_at(fk, NONCE_AT), &[0xff; 4]);
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("does not hash to its stored hash"), "{why}");
}

/// The copy's tip sits above the named block, so only the side pass reads it.
#[test]
fn refuses_a_forged_header_above_the_named_block() {
    let dst = copy_datadir("assumehot-side");
    let tip_fk = source().header_fk[TIP as usize];
    patch(&dst, "header.body", header_at(tip_fk, NONCE_AT), &[0xff; 4]);
    let why = refusal(&dst, hash_at(TIP - 1));
    assert!(why.contains(&format!("at height {TIP}")), "{why}");
}

/// The child's edge moved to `spend`'s create under block A. That create
/// has the same txid, so the rebuilt block and its merkle root still match;
/// only the order check sees the parent is not on the walked chain.
#[test]
fn refuses_an_input_edge_to_a_create_off_the_chain() {
    let src = source();
    let dst = copy_datadir("assumehot-edge");
    let pack = |parent| {
        InputEdge {
            parent: Fk(parent),
            vout: 3,
        }
        .pack()
        .unwrap()
    };
    patch_unique(
        &dst,
        "input.body",
        &pack(src.spend_main),
        &pack(src.spend_side),
    );
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("not on the chain before it"), "{why}");
}

/// Row `fk` of a `header_txs` column.
fn range_row(fk: u64) -> u64 {
    TABLE_HEADER + (fk - 1) * 8
}

fn assert_archived(q: &Query, hash: [u8; 32], archived: bool) {
    assert_eq!(
        q.is_block_archived(&hash).unwrap(),
        archived,
        "{}",
        display(hash)
    );
}

/// A running node clears a body that fails its merkle check and keeps its
/// creates, so a source can hold creates no header names. Block A's range is
/// cleared here; then, in a second copy, moved onto block B's, which the
/// walk sees as two headers sharing creates and drops from A.
#[test]
fn creates_no_header_names_are_left_unconnected() {
    let src = source();
    let side_hash = |q: &Query| q.get_header(Fk(src.side_fk)).unwrap().hash;
    let cleared = copy_datadir("assumehot-cleared");
    for name in ["header_txs_first.body", "header_txs_count.body"] {
        patch(&cleared, name, range_row(src.side_fk), &[0; 8]);
    }
    let moved = copy_datadir("assumehot-moved");
    let main = range_row(src.header_fk[SPEND_HEIGHT as usize]) as usize;
    let first = std::fs::read(moved.join("store/header_txs_first.body")).unwrap();
    patch(
        &moved,
        "header_txs_first.body",
        range_row(src.side_fk),
        &first[main..main + 8],
    );
    for dst in [cleared, moved] {
        let handle = run_node(adopting(&dst, hash_at(TIP))).expect("adopt");
        let q = &handle.query;
        assert_serves_source_through(q, TIP);
        assert_archived(q, side_hash(q), false);
        let cb1 = src.blocks[1].txdata[0].compute_txid().to_byte_array();
        assert_eq!(q.spenders(&cb1, 0).unwrap().len(), 1);
        handle.shutdown().unwrap();
    }
}

/// Blocks off the named chain get the same body checks on their own chain.
/// One that fails loses its body, as on a running node, and IBD fetches it
/// again: here the child's edge moved to `spend` under block A (same txid,
/// so the merkle root still matches), and in a second copy block A's own
/// `txid.body` row is forged.
#[test]
fn a_side_body_that_fails_its_checks_is_dropped() {
    let src = source();
    let edge = copy_datadir("assumehot-side-edge");
    let pack = |parent| {
        InputEdge {
            parent: Fk(parent),
            vout: 3,
        }
        .pack()
        .unwrap()
    };
    patch_unique(
        &edge,
        "input.body",
        &pack(src.spend_main),
        &pack(src.spend_side),
    );
    let handle = run_node(adopting(&edge, hash_at(SPEND_HEIGHT))).expect("adopt below the child");
    let q = &handle.query;
    assert_eq!(q.tip_height(), Some(Height(SPEND_HEIGHT)));
    assert_archived(q, hash_at(CHILD_HEIGHT), false);
    assert_archived(q, hash_at(CHILD_HEIGHT + 1), true);
    handle.shutdown().unwrap();

    let txid = copy_datadir("assumehot-side-txid");
    patch(&txid, "txid.body", txid_row(src.spend_side), &[0x55; 32]);
    let handle = run_node(adopting(&txid, hash_at(TIP))).expect("adopt beside block A");
    let q = &handle.query;
    assert_serves_source_through(q, TIP);
    assert_archived(q, q.get_header(Fk(src.side_fk)).unwrap().hash, false);
    handle.shutdown().unwrap();
}

#[test]
fn refuses_two_headers_with_one_hash() {
    let src = source();
    let dst = copy_datadir("assumehot-dup");
    patch(
        &dst,
        "header.body",
        header_at(src.side_fk, HASH_AT),
        &hash_at(SPEND_HEIGHT),
    );
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("with one hash"), "{why}");
    assert_untouched(&dst);
}

/// A kill -9 snapshot: the tip block's creates are on disk, and no
/// `header_txs` row names them yet. Open cuts them before the walk. The end
/// of the last create (the tip coinbase's witness commitment script) is past
/// `txout.body`'s published length, in the zeros the file was preallocated
/// with, and the re-key leaves those zeros alone.
#[test]
fn a_snapshot_with_unnamed_creates_is_adopted() {
    const UNWRITTEN: u64 = 32;
    let dst = copy_datadir("assumehot-snapshot");
    drop_last_row(&dst, "header_txs_first.body");
    drop_last_row(&dst, "header_txs_count.body");
    let txout = std::fs::read(dst.join("store/txout.body")).unwrap();
    let published = u64::from_le_bytes(txout[8..16].try_into().unwrap());
    let cut = published - UNWRITTEN;
    patch(&dst, "txout.body", 8, &cut.to_le_bytes());
    patch(&dst, "txout.body", cut, &[0; UNWRITTEN as usize]);
    let handle = run_node(adopting(&dst, hash_at(TIP - 1))).expect("adopt the snapshot");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP - 1)));
    assert_serves_source_through(&handle.query, TIP - 1);
    handle.shutdown().unwrap();
    let txout = std::fs::read(dst.join("store/txout.body")).unwrap();
    assert!(
        txout[cut as usize..published as usize]
            .iter()
            .all(|b| *b == 0),
        "past the published length"
    );
}

/// A kill -9 snapshot can hold a torn page whose synced image is in
/// `guard/class_c`. The restore runs before the start reads a table header.
#[test]
fn a_snapshot_with_a_torn_page_is_adopted() {
    let page = |dst: &Path, name: &str| {
        let mut raw = std::fs::read(dst.join("store").join(name)).unwrap();
        patch(dst, name, 0, &vec![0; raw.len().min(4096)]);
        raw.resize(4096, 0);
        raw
    };

    let dst = copy_datadir("assumehot-torn-class-c");
    let image = page(&dst, "confirmed.body");
    rbitcoin_store::page_guard::arm_store_group(
        &dst.join("store"),
        rbitcoin_store::page_guard::CLASS_C_MARK,
        &[("confirmed.body", 0, &image)],
    )
    .unwrap();
    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("adopt the torn snapshot");
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
    assert!(!dst.join("store/guard/class_c").exists());
}

/// Open refuses these images from an older build instead of restoring
/// them, so adoption refuses them before it re-keys.
#[test]
fn refuses_a_legacy_page_image() {
    for name in [
        "confirmed.body.ahead",
        "header_txs_first.body.ahead",
        "header_txs_count.body.ahead",
    ] {
        let dst = copy_datadir("assumehot-legacy-ahead");
        std::fs::write(dst.join("store").join(name), [7u8; 64]).unwrap();
        let why = refusal(&dst, hash_at(TIP));
        assert!(why.contains(name) && why.contains("older build"), "{why}");
        assert_untouched(&dst);
    }
    // A Class A image may be the only copy of a page, and the reset would
    // delete it. A `guard/class_c` beside it is not restored either.
    for name in ["tear_guard", "tear_guard.plan", "txid.body.kept"] {
        let dst = copy_datadir("assumehot-legacy-class-a");
        let store = dst.join("store");
        let mut page = std::fs::read(store.join("confirmed.body")).unwrap();
        page.resize(4096, 0);
        rbitcoin_store::page_guard::arm_store_group(
            &store,
            rbitcoin_store::page_guard::CLASS_C_MARK,
            &[("confirmed.body", 0, &page)],
        )
        .unwrap();
        std::fs::write(store.join(name), [7u8; 64]).unwrap();
        let why = refusal(&dst, hash_at(TIP));
        assert!(
            why.contains("pre-0.10 Class A") && why.contains("the source"),
            "{name}: {why}"
        );
        assert!(store.join(name).exists(), "{name} was removed");
        assert!(store.join("guard/class_c").exists(), "{name}: restored");
        assert_untouched(&dst);
    }
}

/// A source that stopped mid-flush can hold `confirmed[]` rows past its
/// `tip_seal`, or a sealed height whose hash is not the sealed one. Its own
/// open drops them, so adoption refuses a block there.
#[test]
fn refuses_a_block_past_the_copys_tip_seal() {
    use rbitcoin_store::integrity::TipSeal;
    let seal = |dst: &Path, height: u32, hash: [u8; 32]| {
        TipSeal {
            tip_height: height,
            tip_hash: hash,
            confirmed_len: u64::from(height) + 1,
            generation: 1,
        }
        .store(&dst.join("store"))
        .unwrap();
    };
    let dst = copy_datadir("assumehot-seal-other");
    seal(&dst, TIP, [9; 32]);
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("tip_seal"), "{why}");
    assert_untouched_but(&dst, &["tip_seal"]);

    let dst = copy_datadir("assumehot-seal-below");
    seal(&dst, TIP - 1, hash_at(TIP - 1));
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("tip_seal"), "{why}");
    assert_untouched_but(&dst, &["tip_seal"]);

    // The reset has removed `tip_seal` by the time the re-key stops. A
    // restart that names a block past the seal is refused all the same.
    rbitcoin_store::assumehot::stop_rekey_after_ahead_for_test(false);
    let first = run_node(adopting(&dst, hash_at(TIP - 1))).expect_err("stopped in the re-key");
    assert!(first.to_string().contains("test stop"), "{first}");
    assert!(!dst.join("store/tip_seal").exists());
    let why = refusal(&dst, hash_at(TIP));
    assert!(why.contains("tip_seal"), "{why}");

    let handle = run_node(adopting(&dst, hash_at(TIP - 1))).expect("adopt the sealed tip");
    assert_eq!(handle.query.tip_height(), Some(Height(TIP - 1)));
    assert_serves_source_through(&handle.query, TIP - 1);
    handle.shutdown().unwrap();
    assert!(!dst.join("store/assumehot.seal").exists());
}

/// The copied secret moves aside before the reset deletes anything, so a
/// start that stops in the reset leaves a store no release opens.
#[cfg(unix)]
#[test]
fn a_stop_in_the_reset_leaves_no_store_secret() {
    use std::os::unix::fs::PermissionsExt;
    let dst = copy_datadir("assumehot-reset-stop");
    let stuck = dst.join("store/stuck");
    std::fs::create_dir_all(&stuck).unwrap();
    std::fs::write(stuck.join("file"), b"x").unwrap();
    let mode = |m| std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    if std::fs::write(stuck.join("probe"), b"").is_ok() {
        // Root ignores the mode, so the reset cannot be stopped this way.
        mode(0o700);
        return;
    }
    let why = run_node(adopting(&dst, hash_at(TIP))).expect_err("stopped in the reset");
    mode(0o700);
    assert!(why.to_string().contains("stuck"), "{why}");
    assert!(dst.join("store/store.secret.old").exists());
    assert!(!dst.join("store/store.secret").exists(), "{why}");
    let why = Query::open_or_create_tiny(dst.join("store"))
        .err()
        .expect("a plain open refuses")
        .to_string();
    assert!(why.contains("--assumehot"), "{why}");

    let handle = run_node(adopting(&dst, hash_at(TIP))).expect("resume");
    assert_serves_source_through(&handle.query, TIP);
    handle.shutdown().unwrap();
    assert!(!dst.join("store/stuck").exists());
}

/// `spend`'s one-byte witness item under block B, `OP_TRUE`, made `OP_2`
/// in the copy. Its txid, `txid.body` row, and merkle root are unchanged;
/// only the coinbase's witness commitment no longer matches the rebuilt
/// block. Below the six blocks open revalidates, so the walk is what sees it.
#[test]
fn refuses_a_witness_its_block_does_not_commit_to() {
    let src = source();
    let dst = copy_datadir("assumehot-witness");
    let store = dst.join("store");
    let secret: [u8; 32] = secret(&dst).try_into().unwrap();
    let secret = rbitcoin_store::store_secret::StoreSecret::from_bytes(secret);
    let (off, len) = rbitcoin_store::delta_loc::DeltaLoc::open(&store, "seqsigwit")
        .unwrap()
        .range_batch(&[Fk(src.spend_main)])
        .unwrap()[0]
        .unwrap();
    let raw = std::fs::read(store.join("seqsigwit.body")).unwrap();
    // `spend` has one input; its record is the whole range.
    let mut record = raw[off as usize..(off + len) as usize].to_vec();
    rbitcoin_store::tx_table::xor_script_regions_in_input(&mut record, 0, &secret);
    let item = [1, 1, rbitcoin_primitives::OP_TRUE];
    let hits: Vec<usize> = (0..=record.len() - item.len())
        .filter(|&i| record[i..i + item.len()] == item)
        .collect();
    assert_eq!(hits.len(), 1, "one witness item, one byte long");
    record[hits[0] + 2] = 0x52;
    rbitcoin_store::tx_table::xor_script_regions_in_input(&mut record, 0, &secret);
    patch(&dst, "seqsigwit.body", off, &record);

    let why = refusal(&dst, hash_at(TIP));
    assert!(
        why.contains(&format!("at height {SPEND_HEIGHT}")) && why.contains("witness"),
        "{why}"
    );
}

/// Block rules no regtest copy reaches: witness before segwit, and signet
/// block solutions.
#[test]
fn block_rules_check_segwit_height_and_signet_solutions() {
    use rbitcoin_query::assumehot::check_block_rules;
    let regtest = ChainParams::regtest();
    let block = source().blocks[SPEND_HEIGHT as usize].clone();
    check_block_rules(&regtest, SPEND_HEIGHT, &block).expect("the stored block passes");

    let why = check_block_rules(&ChainParams::mainnet(), SPEND_HEIGHT, &block).unwrap_err();
    assert!(why.contains("witness before segwit"), "{why}");

    // A block solved for an `OP_TRUE` challenge, under the default signet.
    let mut signet = Block {
        header: block.header,
        txdata: vec![rbitcoin_consensus::regtest_pad::coinbase_paying(
            1,
            op_true_p2wsh(),
        )],
    };
    signet.txdata[0].input[0].witness = Witness::from_slice(&[vec![0u8; 32]]);
    rbitcoin_consensus::block::apply_witness_commitment(&mut signet);
    rbitcoin_consensus::regtest_pad::append_op_true_signet_push(&mut signet);
    signet.header.merkle_root = signet.compute_merkle_root().unwrap();
    let op_true = ChainParams::custom_signet(
        ScriptBuf::from_bytes(vec![rbitcoin_primitives::OP_TRUE]),
        600,
    )
    .unwrap();
    check_block_rules(&op_true, 1, &signet).expect("its own challenge");
    let why = check_block_rules(&ChainParams::signet(), 1, &signet).unwrap_err();
    assert!(why.contains("signet"), "{why}");
}
