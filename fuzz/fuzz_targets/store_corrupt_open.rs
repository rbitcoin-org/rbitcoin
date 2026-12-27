#![no_main]
//! Fuzz target store_corrupt_open (run/rb-core/fuzz/PLAN.md §1): mutate the on-disk files of a
//! small but populated store (meta, headers, loc, tx table, scripthash, spend delta, undo …),
//! reopen twice and require: no panic; either a coherent chain (tip height ≤ derived, same tip
//! hash across two opens) or a plain refusal; never a silent different tip on reopen.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bitcoin::hashes::Hash as _;
use libfuzzer_sys::fuzz_target;
use rbitcoin_consensus::Milestone;
use rbitcoin_fuzz::{diff_regtest_params, mine_diff_pad, tmp_dir};
use rbitcoin_net::ChainHub;
use rbitcoin_query::Query;

struct Base {
    snapshot: BTreeMap<String, Vec<u8>>,
    work: PathBuf,
}

static BASE: Mutex<Option<Base>> = Mutex::new(None);

fn read_tree(dir: &Path, root: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().into_owned();
        if p.is_dir() {
            read_tree(&p, root, out);
        } else if let Ok(bytes) = fs::read(&p) {
            // Mutate only the small hot files; huge tables are covered by the header/meta paths.
            out.insert(rel, bytes);
        }
    }
}

fn build_base() -> Base {
    let parent = tmp_dir("rbtc-store-corrupt");
    let base_store = parent.join("base");
    let q = Query::open_or_create_tiny(&base_store).expect("open base store");
    let hub = ChainHub::new(q, diff_regtest_params(), Milestone::NONE);
    hub.ensure_genesis().expect("genesis");
    let _pad = mine_diff_pad(&hub, 100).expect("mine_diff_pad 100");
    drop(hub);
    let mut snapshot = BTreeMap::new();
    read_tree(&base_store, &base_store, &mut snapshot);
    assert!(!snapshot.is_empty(), "base store has files");
    Base { snapshot, work: parent.join("work") }
}

fn restore(base: &Base) {
    let _ = fs::remove_dir_all(&base.work);
    for (rel, bytes) in &base.snapshot {
        let p = if rel.is_empty() { base.work.clone() } else { base.work.join(rel) };
        if let Some(dir) = p.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(&p, bytes);
    }
}

struct Cur<'a> {
    d: &'a [u8],
    i: usize,
}
impl<'a> Cur<'a> {
    fn byte(&mut self) -> u8 {
        let b = self.d.get(self.i).copied().unwrap_or(0);
        self.i = (self.i + 1).min(self.d.len().saturating_add(1));
        b
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }
    fn left(&self) -> usize {
        self.d.len().saturating_sub(self.i)
    }
}

fn mutate(base: &Base, data: &[u8]) {
    let names: Vec<&String> = base.snapshot.keys().collect();
    let mut files: BTreeMap<String, Vec<u8>> = base.snapshot.clone();
    let mut cur = Cur { d: data, i: 0 };
    let ops = 1 + (cur.byte() % 4) as usize;
    let _ = data; // first byte consumed above

    for _ in 0..ops {
        let name = names[(cur.u16() as usize) % names.len()].clone();
        let op = cur.byte() % 6;
        let off = cur.u32() as usize;
        let val = cur.byte();
        let len = cur.byte();
        if let Some(bytes) = files.get_mut(&name) {
            let n = bytes.len();
            if n == 0 {
                bytes.push(val);
                continue;
            }
            match op {
                0 => {
                    // truncate / extend
                    let new_len = if len & 1 == 0 { off % (n + 1) } else { n + 1 + (off % 16) };
                    bytes.resize(new_len, val);
                }
                1 => {
                    let pos = off % n;
                    bytes[pos] ^= 1 | (val >> 1);
                }
                2 => {
                    // splice in a few bytes (possibly shifting every record after)
                    let pos = off % (n + 1);
                    let ins: Vec<u8> = (0..len % 5).map(|k| val.wrapping_add(k)).collect();
                    bytes.splice(pos..pos, ins);
                }
                3 => {
                    // zero a 4K page-ish window
                    let page = (off % (n / 512 + 1)) * 512;
                    let end = (page + 512).min(n);
                    for b in &mut bytes[page..end] {
                        *b = 0;
                    }
                }
                4 => {
                    // overwrite a random 1..8-byte window with val
                    let pos = off % n;
                    let cnt = 1 + (len as usize % 8).min(n - pos);
                    for b in &mut bytes[pos..pos + cnt] {
                        *b = val;
                    }
                }
                _ => {
                    // swap two 512-byte-ish blocks
                    let a = (off % (n / 512 + 1)) * 512;
                    let b = (cur.u16() as usize % (n / 512 + 1)) * 512;
                    if a != b {
                        let size = 512.min(n.saturating_sub(a)).min(n.saturating_sub(b));
                        for k in 0..size {
                            bytes.swap(a + k, b + k);
                        }
                    }
                }
            }
        }
    }

    // Write back the mutated files over the restored base.
    restore(base);
    for (rel, bytes) in &files {
        let p = if rel.is_empty() { base.work.clone() } else { base.work.join(rel) };
        if let Some(dir) = p.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(&p, bytes);
    }
}

fn open_once(store: &Path) -> Result<Option<(Option<u32>, Option<[u8; 32]>)>, String> {
    let q = match Query::open_or_create_tiny(store) {
        Ok(q) => q,
        Err(e) => return Err(e.to_string()),
    };
    if let Err(e) = rbitcoin_query::replay_spend_annotations(&q) {
        return Err(e.to_string());
    }
    let hub = ChainHub::new(q, diff_regtest_params(), Milestone::NONE);
    let tip = hub.tip_height().map(|h| h);
    let hash = hub.tip_hash().map(|h| *h.as_byte_array());
    Ok(Some((tip, hash)))
}

fn acceptable_refusal(msg: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "corrupt record:",
        "invalid store magic",
        "unsupported schema version",
        "unexpected table kind",
        "store meta missing",
        "io error at",
        "record not found",
        "invalid foreign key",
        "unexpected length",
    ];
    PREFIXES.iter().any(|p| msg.starts_with(p)) || msg.contains("corrupt")
}

fuzz_target!(|data: &[u8]| {
    let mut slot = BASE.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(build_base());
    }
    let base = slot.as_mut().unwrap();
    mutate(base, data);

    let first = open_once(&base.work);
    match first {
        Ok(Some((tip, hash))) => {
            if let Some(h) = tip {
                if h > 100 {
                    panic!("store_corrupt_open: reopened tip {h} > populated 100 on input {data:?}");
                }
            }
            if tip.is_none() {
                panic!("store_corrupt_open: opened store has no tip on input {data:?}");
            }
            // Second open must agree on the tip it kept.
            match open_once(&base.work) {
                Ok(Some((tip2, hash2))) => {
                    if tip2 != tip || hash2 != hash {
                        panic!(
                            "store_corrupt_open: reopen changed tip {tip:?}/{hash:?} -> {tip2:?}/{hash2:?} on input {data:?}"
                        );
                    }
                }
                Ok(None) => panic!("store_corrupt_open: second open None on input {data:?}"),
                Err(e) => {
                    if !acceptable_refusal(&e) {
                        panic!("store_corrupt_open: second open refused unexpectedly: {e:?} on input {data:?}");
                    }
                }
            }
        }
        Ok(None) => panic!("store_corrupt_open: open returned None"),
        Err(e) => {
            if !acceptable_refusal(&e) {
                panic!("store_corrupt_open: refusal is not a store-corrupt error: {e:?} on input {data:?}");
            }
        }
    }
});
