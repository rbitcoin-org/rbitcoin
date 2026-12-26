use bitcoin::hashes::Hash;
use bitcoin::Txid;
use rbitcoin_mempool::error::MempoolError;
use rbitcoin_mempool::packed::{VinAux, SIGOP_COST_OFF};
use rbitcoin_mempool::store::Mempool;
use rbitcoin_mempool::store::*;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

/// Rewrite a closed current pool under `dir` as schema 2 (drop each
/// record's sigops and accept time, stamp headers 2) — pre-upgrade fixture.
pub(crate) fn downgrade_to_schema2(dir: &Path) {
    downgrade_to(dir, 2);
}

/// Rewrite a closed current pool under `dir` as schema 3 (drop each
/// record's accept time, stamp headers 3) — pre-upgrade fixture.
pub(crate) fn downgrade_to_schema3(dir: &Path) {
    downgrade_to(dir, 3);
}

fn downgrade_to(dir: &Path, schema: u16) {
    let mut slots = fs::read(dir.join("slots")).unwrap();
    let body = fs::read(dir.join("tx.body")).unwrap();
    let cap = u32::from_le_bytes(slots[8..12].try_into().unwrap());
    let mut new_body = body[..BODY_HEADER].to_vec();
    for slot in 0..cap as usize {
        let off = SLOTS_HEADER + slot * SLOT_REC;
        if slots[off] != SLOT_LIVE {
            continue;
        }
        let b_off = u64::from_le_bytes(slots[off + 4..off + 12].try_into().unwrap()) as usize;
        let b_len = u32::from_le_bytes(slots[off + 12..off + 16].try_into().unwrap()) as usize;
        let mut rec = body[b_off..b_off + b_len].to_vec();
        let from = if schema == 2 {
            SIGOP_COST_OFF
        } else {
            SIGOP_COST_OFF + 8
        };
        rec.drain(from..SIGOP_COST_OFF + 16);
        slots[off + 4..off + 12].copy_from_slice(&(new_body.len() as u64).to_le_bytes());
        slots[off + 12..off + 16].copy_from_slice(&(rec.len() as u32).to_le_bytes());
        new_body.extend_from_slice(&rec);
    }
    let len = new_body.len() as u64;
    new_body[8..16].copy_from_slice(&len.to_le_bytes());
    new_body[4..6].copy_from_slice(&schema.to_le_bytes());
    slots[4..6].copy_from_slice(&schema.to_le_bytes());
    let mut meta = fs::read(dir.join("meta")).unwrap();
    meta[4..6].copy_from_slice(&schema.to_le_bytes());
    fs::write(dir.join("tx.body"), new_body).unwrap();
    fs::write(dir.join("slots"), slots).unwrap();
    fs::write(dir.join("meta"), meta).unwrap();
}

fn tmp_dir() -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled("mempool").unwrap()
}

fn tiny_tx() -> bitcoin::Transaction {
    rbitcoin_consensus::testutil::tx_v2(
        vec![rbitcoin_consensus::testutil::tx_in_out_max(
            bitcoin::OutPoint::null(),
        )],
        vec![rbitcoin_consensus::testutil::tx_out(
            1,
            bitcoin::ScriptBuf::new(),
        )],
    )
}

fn put_live(mp: &mut Mempool, tid: &Txid, fee: u64, weight: u64) -> u32 {
    let tx = tiny_tx();
    mp.append_live_tx(
        &tx,
        tid,
        &tx.compute_wtxid(),
        fee,
        weight,
        0,
        1_700_000_000,
        &[],
    )
    .unwrap()
}

fn live_ids(dir: &Path) -> Vec<Txid> {
    Mempool::open_or_create(dir)
        .unwrap()
        .load_live_txs()
        .unwrap()
        .iter()
        .map(|tx| tx.packed.txid)
        .collect()
}

fn has_torn_dir(dir: &Path) -> bool {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|ent| ent.ok())
        .any(|ent| ent.file_name().to_string_lossy().starts_with("torn-"))
}

fn move_only_record(dir: &Path, to: usize) {
    let mut slots = fs::read(dir.join("slots")).unwrap();
    let body = fs::read(dir.join("tx.body")).unwrap();
    let off = SLOTS_HEADER;
    assert_eq!(slots[off], SLOT_LIVE);
    let b_off = u64::from_le_bytes(slots[off + 4..off + 12].try_into().unwrap()) as usize;
    let b_len = u32::from_le_bytes(slots[off + 12..off + 16].try_into().unwrap()) as usize;
    assert!(to >= b_off);
    let mut new_body = body[..b_off].to_vec();
    new_body.resize(to, 0);
    new_body.extend_from_slice(&body[b_off..b_off + b_len]);
    let len = new_body.len() as u64;
    new_body[8..16].copy_from_slice(&len.to_le_bytes());
    slots[off + 4..off + 12].copy_from_slice(&(to as u64).to_le_bytes());
    fs::write(dir.join("tx.body"), new_body).unwrap();
    fs::write(dir.join("slots"), slots).unwrap();
}

fn cross_sector_sigop_pool(dir: &Path) -> Txid {
    let tx = tiny_tx();
    let tid = tx.compute_txid();
    {
        let mut mp = Mempool::open_or_create(dir).unwrap();
        mp.append_live_tx(
            &tx,
            &tid,
            &tx.compute_wtxid(),
            55,
            400,
            12,
            1_700_000_000,
            &[],
        )
        .unwrap();
        mp.flush().unwrap();
    }
    downgrade_to_schema2(dir);
    let record = 510 - SIGOP_COST_OFF;
    let mp = Mempool::open_or_create(dir).unwrap();
    assert_eq!(mp.load_live_txs().unwrap()[0].packed.sigop_cost, None);
    drop(mp);
    move_only_record(dir, record);
    tid
}

fn rewrite_one_record(dir: &Path, edit: impl FnOnce(&mut Vec<u8>)) {
    let mut slots = fs::read(dir.join("slots")).unwrap();
    let mut body = fs::read(dir.join("tx.body")).unwrap();
    let off = SLOTS_HEADER;
    assert_eq!(slots[off], SLOT_LIVE);
    let b_off = u64::from_le_bytes(slots[off + 4..off + 12].try_into().unwrap()) as usize;
    let b_len = u32::from_le_bytes(slots[off + 12..off + 16].try_into().unwrap()) as usize;
    let mut rec = body[b_off..b_off + b_len].to_vec();
    edit(&mut rec);
    slots[off + 12..off + 16].copy_from_slice(&(rec.len() as u32).to_le_bytes());
    body.truncate(b_off);
    body.extend_from_slice(&rec);
    let len = body.len() as u64;
    body[8..16].copy_from_slice(&len.to_le_bytes());
    fs::write(dir.join("tx.body"), body).unwrap();
    fs::write(dir.join("slots"), slots).unwrap();
}

/// Schema 2 and 3 pools migrate on open (preserving vin aux / sigop cost and
/// stamping durable accept time), and cross-sector sigop updates stay safe
/// across low-sector-first writes.
#[test]
fn schema2_schema3_migration_and_cross_sector_sigop_update() {
    let tx = tiny_tx();
    let tid = tx.compute_txid();

    // 1. Schema 2 converts with unknown sigops, preserves VinAux, and persists set_sigop_cost.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        let aux = [VinAux {
            prev_txid: tx.input[0].previous_output.txid,
            vout: tx.input[0].previous_output.vout,
            script_hash: Some([0x11u8; 32]),
            create_fk: None,
        }];
        mp.append_live_tx(
            &tx,
            &tid,
            &tx.compute_wtxid(),
            55,
            400,
            12,
            1_700_000_000,
            &aux,
        )
        .unwrap();
        mp.flush().unwrap();
    }
    downgrade_to_schema2(&dir);
    let mut mp = Mempool::open_or_create(&dir).expect("schema 2 converts");
    for f in ["meta", "slots", "tx.body"] {
        assert_eq!(
            &fs::read(dir.join(f)).unwrap()[4..6],
            &MEM_SCHEMA.to_le_bytes(),
            "{f}"
        );
    }
    let live = mp.load_live_txs().unwrap();
    assert_eq!(live.len(), 1);
    let p = &live[0].packed;
    assert_eq!(
        (p.fee_sat, p.weight, p.txid, p.sigop_cost),
        (55, 400, tid, None)
    );
    assert_eq!(p.vins[0].script_hash, Some([0x11u8; 32]));
    mp.set_sigop_cost(live[0].slot, 12).unwrap();
    drop(mp);
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()[0]
            .packed
            .sigop_cost,
        Some(12)
    );

    // 2. Schema 3 keeps sigop_cost and stamps a durable migrate-time accept_secs.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.append_live_tx(
            &tx,
            &tid,
            &tx.compute_wtxid(),
            55,
            400,
            12,
            1_700_000_000,
            &[],
        )
        .unwrap();
        mp.flush().unwrap();
    }
    downgrade_to_schema3(&dir);
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mp = Mempool::open_or_create(&dir).expect("schema 3 converts");
    for f in ["meta", "slots", "tx.body"] {
        assert_eq!(
            &fs::read(dir.join(f)).unwrap()[4..6],
            &MEM_SCHEMA.to_le_bytes(),
            "{f}"
        );
    }
    let live = mp.load_live_txs().unwrap();
    assert_eq!(live.len(), 1);
    let p = &live[0].packed;
    assert_eq!(
        (p.fee_sat, p.weight, p.txid, p.sigop_cost),
        (55, 400, tid, Some(12))
    );
    assert!(p.accept_secs >= before && p.accept_secs < before + 60);
    let stamped = p.accept_secs;
    drop(mp);
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()[0]
            .packed
            .accept_secs,
        stamped
    );

    // 3. Cross-sector sigop cost writes durably and crash between sectors decodes as None.
    let dir = tmp_dir();
    let ctid = cross_sector_sigop_pool(&dir);
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let live = mp.load_live_txs().unwrap();
    assert_eq!(live[0].packed.txid, ctid);
    mp.set_sigop_cost(live[0].slot, 0x0400).unwrap();
    assert_eq!(
        mp.load_live_txs().unwrap()[0].packed.sigop_cost,
        Some(0x0400)
    );
    drop(mp);
    assert_eq!(
        &fs::read(dir.join("tx.body")).unwrap()[510..518],
        &0x0400u64.to_le_bytes()
    );
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()[0]
            .packed
            .sigop_cost,
        Some(0x0400)
    );
    let mut file = OpenOptions::new()
        .write(true)
        .open(dir.join("tx.body"))
        .unwrap();
    file.seek(SeekFrom::Start(512)).unwrap();
    file.write_all(&[0xFFu8; 6]).unwrap();
    drop(file);
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()[0]
            .packed
            .sigop_cost,
        None
    );
}

/// Legacy schema v1 converts on open, unknown future schema returns `BadSchema`,
/// bad legacy slot ranges return `Corrupt`, and stale `meta`/`slots` headers
/// are restamped cleanly.
#[test]
fn schema_v1_unknown_bad_legacy_ranges_and_stale_header_restamp() {
    use bitcoin::consensus::encode::serialize;

    // 1. Schema v1 converts cleanly and reloads as current schema.
    let dir = tmp_dir();
    let tx = tiny_tx();
    let raw = serialize(&tx);
    let tid = tx.compute_txid();
    let (fee, weight) = (123u64, 400u64);
    {
        let mut meta = [0u8; META_LEN];
        write_meta_bytes(&mut meta, 0, 4, 1, 0);
        meta[4..6].copy_from_slice(&1u16.to_le_bytes());
        fs::write(dir.join("meta"), meta).unwrap();
        let mut slots = vec![0u8; SLOTS_HEADER + 4 * SLOT_REC];
        slots[0..4].copy_from_slice(&MEM_MAGIC);
        slots[4..6].copy_from_slice(&1u16.to_le_bytes());
        slots[8..12].copy_from_slice(&4u32.to_le_bytes());
        let off = SLOTS_HEADER;
        slots[off] = SLOT_LIVE;
        let body_len = (16 + raw.len()) as u32;
        slots[off + 4..off + 12].copy_from_slice(&(BODY_HEADER as u64).to_le_bytes());
        slots[off + 12..off + 16].copy_from_slice(&body_len.to_le_bytes());
        slots[off + 16..off + 48].copy_from_slice(tid.as_byte_array());
        fs::write(dir.join("slots"), &slots).unwrap();
        let mut body = vec![0u8; BODY_HEADER + body_len as usize];
        body[0..4].copy_from_slice(&MEM_MAGIC);
        body[4..6].copy_from_slice(&1u16.to_le_bytes());
        body[8..16].copy_from_slice(&((BODY_HEADER + body_len as usize) as u64).to_le_bytes());
        body[BODY_HEADER..BODY_HEADER + 8].copy_from_slice(&fee.to_le_bytes());
        body[BODY_HEADER + 8..BODY_HEADER + 16].copy_from_slice(&weight.to_le_bytes());
        body[BODY_HEADER + 16..].copy_from_slice(&raw);
        fs::write(dir.join("tx.body"), &body).unwrap();
    }
    let mp = Mempool::open_or_create(&dir).expect("v1 converts");
    let live = mp.load_live_txs().unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(
        (
            live[0].packed.fee_sat,
            live[0].packed.weight,
            live[0].packed.txid,
            live[0].packed.wtxid
        ),
        (fee, weight, tid, tx.compute_wtxid())
    );
    assert_eq!(serialize(&live[0].packed.tx), raw);
    assert!(live[0]
        .packed
        .vins
        .iter()
        .all(|v| v.script_hash.is_none() && v.create_fk.is_none()));
    drop(mp);
    assert_eq!(
        &fs::read(dir.join("meta")).unwrap()[4..6],
        &MEM_SCHEMA.to_le_bytes()
    );
    assert_eq!(
        &fs::read(dir.join("tx.body")).unwrap()[4..6],
        &MEM_SCHEMA.to_le_bytes()
    );
    let live2 = Mempool::open_or_create(&dir)
        .unwrap()
        .load_live_txs()
        .unwrap();
    assert_eq!(
        (
            live2.len(),
            live2[0].packed.txid,
            serialize(&live2[0].packed.tx)
        ),
        (1, tid, raw)
    );

    // 2. Unknown future schema is refused.
    let dir = tmp_dir();
    let next = MEM_SCHEMA + 1;
    let mut meta = [0u8; META_LEN];
    write_meta_bytes(&mut meta, 0, 4, 0, 0);
    meta[4..6].copy_from_slice(&next.to_le_bytes());
    fs::write(dir.join("meta"), meta).unwrap();
    let mut slots = vec![0u8; SLOTS_HEADER + 4 * SLOT_REC];
    slots[0..4].copy_from_slice(&MEM_MAGIC);
    slots[4..6].copy_from_slice(&next.to_le_bytes());
    fs::write(dir.join("slots"), &slots).unwrap();
    let mut body = vec![0u8; BODY_HEADER];
    body[0..4].copy_from_slice(&MEM_MAGIC);
    body[4..6].copy_from_slice(&next.to_le_bytes());
    body[8..16].copy_from_slice(&(BODY_HEADER as u64).to_le_bytes());
    fs::write(dir.join("tx.body"), &body).unwrap();
    assert!(matches!(Mempool::open_or_create(&dir), Err(MempoolError::BadSchema(s)) if s == next));

    // 3. Schema 2 bad slot ranges return Corrupt without panicking.
    let range_err = "legacy live slot body range";
    for (body_off, len, want) in [
        (None, None, range_err),
        (None, Some(V1_BODY_PREFIX - 1), range_err),
        (None, Some(V1_BODY_PREFIX), "packed live short"),
        (Some(u64::MAX - 7), Some(V1_BODY_PREFIX), range_err),
    ] {
        let dir = tmp_dir();
        {
            let mut mp = Mempool::open_or_create(&dir).unwrap();
            mp.append_live_tx(
                &tx,
                &tid,
                &tx.compute_wtxid(),
                55,
                400,
                12,
                1_700_000_000,
                &[],
            )
            .unwrap();
            mp.flush().unwrap();
        }
        downgrade_to_schema2(&dir);
        let mut slots = fs::read(dir.join("slots")).unwrap();
        let body_len = fs::metadata(dir.join("tx.body")).unwrap().len() as usize;
        let off = SLOTS_HEADER + 12;
        let len = len.unwrap_or(body_len);
        slots[off..off + 4].copy_from_slice(&(len as u32).to_le_bytes());
        if let Some(body_off) = body_off {
            slots[off - 8..off].copy_from_slice(&body_off.to_le_bytes());
        }
        fs::write(dir.join("slots"), slots).unwrap();
        let r = Mempool::open_or_create(&dir).err();
        assert!(
            matches!(r, Some(MempoolError::Corrupt(m)) if m == want),
            "len {len}: {r:?}"
        );
    }

    // 4. Stale meta or slots header is restamped on open while keeping the record.
    for stale in ["meta", "slots"] {
        let dir = tmp_dir();
        let stid = Txid::from_byte_array([0x21; 32]);
        {
            let mut mp = Mempool::open_or_create(&dir).unwrap();
            put_live(&mut mp, &stid, 5, 400);
            mp.flush().unwrap();
        }
        let mut b = fs::read(dir.join(stale)).unwrap();
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        fs::write(dir.join(stale), b).unwrap();
        let mp = Mempool::open_or_create(&dir).unwrap();
        assert_eq!(
            &fs::read(dir.join(stale)).unwrap()[4..6],
            &MEM_SCHEMA.to_le_bytes(),
            "{stale}"
        );
        assert_eq!(mp.load_live_txs().unwrap()[0].packed.txid, stid);
    }
}

/// A new `meta` is published through a synced rename; on Unix debug builds,
/// new `slots` and `tx.body` directory entries are also synced before open.
#[test]
fn new_meta_slots_and_body_names_are_synced() {
    let dir = tmp_dir();
    let assert_dir_synced = |what: &str, f: fn(&Path) -> Result<(), MempoolError>| {
        rbitcoin_store::file::arm_fsync_dir_trace();
        f(dir.path()).unwrap();
        let synced = rbitcoin_store::file::take_fsynced_dirs();
        assert!(
            synced.iter().any(|d| d == dir.path()),
            "mempool {what} not synced: {synced:?}"
        );
    };
    assert_dir_synced("meta", |d| open_or_init_meta(&d.join("meta")).map(|_| ()));
    #[cfg(all(unix, debug_assertions))]
    {
        assert_dir_synced("slots", |d| {
            open_or_init_slots(&d.join("slots"), 4).map(|_| ())
        });
        assert_dir_synced("tx.body", |d| {
            open_or_init_body(&d.join("tx.body")).map(|_| ())
        });
    }
}

/// Fresh open/reopen/flush, short/long slots & body validation, `persist_due`
/// 5s cadence, slot stats, and `BadMagic`.
#[test]
fn empty_create_reopen_slot_stats_bad_magic_and_persist_cadence() {
    // 1. Empty create/reopen, trailing slot slack accepted, short slots/body rejected.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).expect("create");
        let m = mp.meta();
        assert_eq!(
            (m.generation, m.live_count, m.slot_cap),
            (0, 0, DEFAULT_SLOT_CAP)
        );
        mp.flush().expect("flush");
        assert_eq!(mp.generation(), 1);
    }
    {
        let mp = Mempool::open_or_create(&dir).expect("reopen");
        assert_eq!((mp.generation(), mp.live_count()), (1, 0));
        assert!(
            mp.dir().join("meta").exists()
                && mp.dir().join("slots").exists()
                && mp.dir().join("tx.body").exists()
        );
    }
    assert_eq!(
        fs::metadata(dir.join("tx.body")).unwrap().len(),
        BODY_HEADER as u64
    );
    let slots_path = dir.join("slots");
    let slots = fs::read(&slots_path).unwrap();
    let mut longer = slots.clone();
    longer.push(0xab);
    fs::write(&slots_path, &longer).unwrap();
    Mempool::open_or_create(&dir).expect("longer slots opens");
    fs::write(&slots_path, &slots[..slots.len() - 1]).unwrap();
    assert!(matches!(
        Mempool::open_or_create(&dir),
        Err(MempoolError::Corrupt("slots file short"))
    ));
    fs::write(&slots_path, &slots).unwrap();
    let body_path = dir.join("tx.body");
    let body = fs::read(&body_path).unwrap();
    assert_eq!(body.len(), BODY_HEADER);
    fs::write(&body_path, &body[..BODY_HEADER - 1]).unwrap();
    assert!(matches!(
        Mempool::open_or_create(&dir),
        Err(MempoolError::Corrupt("body too short"))
    ));

    // 2. persist_due waits PERSIST_INTERVAL_MS before persisting admits.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        put_live(&mut mp, &Txid::from_byte_array([0x22; 32]), 1, 400);
        mp.persist_due().unwrap();
        assert_eq!(mp.live_count(), 1);
    }
    assert_eq!(Mempool::open_or_create(&dir).unwrap().live_count(), 0);
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        put_live(&mut mp, &Txid::from_byte_array([0x33; 32]), 1, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
    }
    assert_eq!(Mempool::open_or_create(&dir).unwrap().live_count(), 1);
    // The admit that grows the slot table is persisted like any other.
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        mp.testing_set_slot_cap(1);
        put_live(&mut mp, &Txid::from_byte_array([0x44; 32]), 1, 400);
        assert!(mp.meta().slot_cap > 1);
        put_live(&mut mp, &Txid::from_byte_array([0x55; 32]), 1, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
    }
    assert_eq!(
        live_ids(&dir),
        [0x33, 0x44, 0x55].map(|b| Txid::from_byte_array([b; 32]))
    );

    // 3. Append, slot_stats, mark_slot_dead bounds, and BadMagic.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let cap = mp.meta().slot_cap;
    let slot = put_live(&mut mp, &Txid::from_byte_array([0x11; 32]), 10, 400);
    assert_eq!((mp.live_count(), mp.slot_stats()), (1, (cap - 1, 1, 0)));
    mp.flush().unwrap();
    drop(mp);
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    assert_eq!((mp.live_count(), mp.slot_stats()), (1, (cap - 1, 1, 0)));
    mp.mark_slot_dead(slot).unwrap();
    assert_eq!((mp.live_count(), mp.slot_stats()), (0, (cap - 1, 0, 1)));
    assert!(mp.mark_slot_dead(u32::MAX).is_err());

    let dir2 = tmp_dir();
    drop(Mempool::open_or_create(&dir2).unwrap());
    OpenOptions::new()
        .write(true)
        .open(dir2.join("meta"))
        .unwrap()
        .write_all(b"BAD!")
        .unwrap();
    assert!(matches!(
        Mempool::open_or_create(&dir2),
        Err(MempoolError::BadMagic)
    ));
}

/// Single/batch `DEAD` syncs and `persist_if_dirty` leave `tx.body` untouched;
/// reused dead slots neither resurrect evicted txs on `sync_deaths` nor drop
/// replacements on `persist_due`.
#[test]
fn dead_sync_slot_reuse_and_body_immutability() {
    // 1. Single & batch sync_deaths + persist_if_dirty never rewrite tx.body.
    for (count, tag, via_dirty) in [(1u32, 0x11u8, false), (8, 0xD0, false), (8, 0x00, true)] {
        let dir = tmp_dir();
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let mut slots = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut id = [tag; 32];
            if count > 1 {
                id = [0u8; 32];
                id[0] = i as u8;
                id[1] = tag;
            }
            slots.push(put_live(&mut mp, &Txid::from_byte_array(id), 1, 400));
        }
        mp.flush().unwrap();
        let body_before = fs::read(dir.join("tx.body")).unwrap();
        for slot in slots {
            mp.mark_slot_dead(slot).unwrap();
        }
        if via_dirty {
            mp.persist_if_dirty().unwrap();
        } else {
            mp.sync_deaths().unwrap();
            assert_eq!(mp.live_count(), 0);
        }
        assert_eq!(fs::read(dir.join("tx.body")).unwrap(), body_before);
        drop(mp);
        let mp = Mempool::open_or_create(&dir).unwrap();
        assert!(mp.load_live_txs().unwrap().is_empty() && mp.live_count() == 0);
    }

    // 2. Reused dead slot + sync_deaths does not resurrect old tx.
    let dir = tmp_dir();
    let (old, new) = (
        Txid::from_byte_array([0xA1; 32]),
        Txid::from_byte_array([0xA2; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        let slot = put_live(&mut mp, &old, 1, 400);
        mp.flush().unwrap();
        mp.mark_slot_dead(slot).unwrap();
        assert_eq!(put_live(&mut mp, &new, 2, 400), slot);
        mp.sync_deaths().unwrap();
    }
    assert!(!live_ids(&dir).contains(&old));

    // 3. Reused dead slot + persist_due publishes replacement and drops evicted tx.
    let dir = tmp_dir();
    let (old, new) = (
        Txid::from_byte_array([0xB1; 32]),
        Txid::from_byte_array([0xB2; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let slot = put_live(&mut mp, &old, 1, 400);
        mp.flush().unwrap();
        mp.set_now_ms(0);
        mp.mark_slot_dead(slot).unwrap();
        assert_eq!(put_live(&mut mp, &new, 2, 400), slot);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
    }
    let ids = live_ids(&dir);
    assert!(ids.contains(&new) && !ids.contains(&old));
}

/// Compact clears queued death indices (both when the freed index is reused
/// and when it now holds a survivor), and killing an unpersisted admit does
/// not resurrect it.
#[test]
fn compact_and_unpersisted_death_clearing() {
    // 1. compact -> admit in freed slot -> sync_deaths does not publish stale death.
    let dir = tmp_dir();
    let (keep, gone, later) = (
        Txid::from_byte_array([0xC1; 32]),
        Txid::from_byte_array([0xC2; 32]),
        Txid::from_byte_array([0xC3; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        put_live(&mut mp, &keep, 1, 400);
        let dead = put_live(&mut mp, &gone, 1, 400);
        mp.flush().unwrap();
        mp.mark_slot_dead(dead).unwrap();
        mp.compact().unwrap();
        assert_eq!(put_live(&mut mp, &later, 3, 400), dead);
        mp.sync_deaths().unwrap();
    }
    let ids = live_ids(&dir);
    // `later` was never flushed, so sync_deaths must not publish a zero-length live row for it.
    assert!(ids.contains(&keep) && !ids.contains(&gone) && !ids.contains(&later));

    // 2. compact clears a death index that now names the survivor.
    let dir = tmp_dir();
    let (keep, gone) = (
        Txid::from_byte_array([0xD1; 32]),
        Txid::from_byte_array([0xD2; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        let dead = put_live(&mut mp, &gone, 1, 400);
        put_live(&mut mp, &keep, 1, 400);
        mp.flush().unwrap();
        mp.mark_slot_dead(dead).unwrap();
        mp.compact().unwrap();
        mp.sync_deaths().unwrap();
    }
    let ids = live_ids(&dir);
    assert!(ids.contains(&keep) && !ids.contains(&gone));

    // 3. Unpersisted admit marked dead + persist_slots_without_body stays dead.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let slot = put_live(&mut mp, &Txid::from_byte_array([0x44; 32]), 1, 400);
        mp.mark_slot_dead(slot).unwrap();
        mp.persist_slots_without_body().unwrap();
    }
    let mp = Mempool::open_or_create(&dir).unwrap();
    assert_eq!(mp.live_count(), 0);
    assert!(mp.load_live_txs().unwrap().is_empty());
}

/// ActiveMempool quarantine: truncated `guard/flush`, corrupt varint record
/// counts (input/output/witness), and oversized `meta.slot_cap` are all moved
/// aside into `torn-*` while keeping `fee_history` intact.
#[test]
fn quarantine_corrupt_flush_mark_record_count_and_oversized_cap() {
    // 1. Truncated guard/flush is quarantined; fee_history stays.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        put_live(&mut mp, &Txid::from_byte_array([0xF1; 32]), 1, 400);
        mp.flush().unwrap();
    }
    fs::write(dir.join("fee_history"), b"keep").unwrap();
    fs::create_dir_all(dir.join("guard")).unwrap();
    fs::write(dir.join("guard/flush"), b"torn").unwrap();
    rbitcoin_mempool::ActiveMempool::open_or_create(&dir).expect("quarantined");
    assert!(!dir.join("guard/flush").exists() && dir.join("fee_history").is_file());
    let torn = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|ent| ent.ok())
        .find(|ent| ent.file_name().to_string_lossy().starts_with("torn-"))
        .expect("torn dir")
        .path();
    assert_eq!(fs::read(torn.join("guard/flush")).unwrap(), b"torn");

    // 2. Corrupt input/output/witness counts open empty and move sidecar aside.
    let mut tx = tiny_tx();
    tx.input[0].previous_output = bitcoin::OutPoint::new(Txid::from_byte_array([0x21; 32]), 0);
    tx.input[0].witness.push([0xAA; 16]);
    let tid = tx.compute_txid();
    for at in [104, 105, 104 + 2 + 1 + 32 + 1] {
        let dir = tmp_dir();
        {
            let mut mp = Mempool::open_or_create(&dir).unwrap();
            mp.append_live_tx(&tx, &tid, &tx.compute_wtxid(), 1, 400, 0, 1, &[])
                .unwrap();
            mp.flush().unwrap();
        }
        rewrite_one_record(&dir, |rec| {
            assert_eq!(rec[at], 1);
            let mut huge = vec![0xFF];
            huge.extend_from_slice(&u64::MAX.to_le_bytes());
            rec.splice(at..=at, huge);
        });
        let mp = rbitcoin_mempool::ActiveMempool::open_with_limit_persist(
            &dir,
            rbitcoin_mempool::DEFAULT_MAX_MEMPOOL_WEIGHT,
            true,
        )
        .expect("quarantined");
        assert_eq!(mp.live_count(), 0);
        assert!(has_torn_dir(&dir), "at {at}");
    }

    // 3. Oversized meta slot_cap with missing slots is moved aside.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        put_live(&mut mp, &tiny_tx().compute_txid(), 1, 400);
        mp.flush().unwrap();
    }
    let mut meta = fs::read(dir.join("meta")).unwrap();
    meta[16..20].copy_from_slice(&(MAX_SLOT_CAP + 1).to_le_bytes());
    fs::write(dir.join("meta"), meta).unwrap();
    fs::remove_file(dir.join("slots")).unwrap();
    let mp = rbitcoin_mempool::ActiveMempool::open_with_limit_persist(
        &dir,
        rbitcoin_mempool::DEFAULT_MAX_MEMPOOL_WEIGHT,
        true,
    )
    .expect("quarantined");
    assert_eq!(mp.live_count(), 0);
    assert!(has_torn_dir(&dir));
}

/// Slot demotion past durable body length, torn `tx.body` logical length,
/// new-body/old-slots reopen, and live record 88/87-byte prefix boundary.
#[test]
fn persist_slots_demotion_and_new_body_old_slots_reopen() {
    let t1 = Txid::from_byte_array([0x01; 32]);
    let t2 = Txid::from_byte_array([0x02; 32]);

    // 1. persist_slots_without_body demotes LIVE past durable body to FREE while keeping txid.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    mp.set_now_ms(0);
    put_live(&mut mp, &t1, 1, 400);
    mp.persist_slots_without_body().unwrap();
    let on_disk = fs::read(dir.join("slots")).unwrap();
    assert_eq!(on_disk[SLOTS_HEADER], SLOT_FREE);
    assert_eq!(
        &on_disk[SLOTS_HEADER + 16..SLOTS_HEADER + 48],
        t1.as_byte_array()
    );
    drop(mp);
    let mp = Mempool::open_or_create(&dir).unwrap();
    assert!(mp.load_live_txs().unwrap().is_empty() && mp.slots[SLOTS_HEADER] == SLOT_FREE);

    // 2. Crash where slots is LIVE past published body_logical_len frees the slot on open.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        put_live(&mut mp, &Txid::from_byte_array([0x11; 32]), 1, 400);
        mp.flush().unwrap();
    }
    let mut body = fs::read(dir.join("tx.body")).unwrap();
    assert!(u64::from_le_bytes(body[8..16].try_into().unwrap()) > BODY_HEADER as u64);
    body[8..16].copy_from_slice(&(BODY_HEADER as u64).to_le_bytes());
    fs::write(dir.join("tx.body"), &body).unwrap();
    assert_eq!(
        fs::read(dir.join("slots")).unwrap()[SLOTS_HEADER],
        SLOT_LIVE
    );
    let mp = Mempool::open_or_create(&dir).unwrap();
    assert!(mp.load_live_txs().unwrap().is_empty() && mp.slots[SLOTS_HEADER] == SLOT_FREE);

    // 3. New body + old slots still loads cleanly; 88 vs 87 byte live length boundary.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    put_live(&mut mp, &t1, 1, 400);
    mp.flush().unwrap();
    let slots_first = fs::read(dir.join("slots")).unwrap();
    put_live(&mut mp, &t2, 1, 400);
    mp.flush().unwrap();
    drop(mp);
    fs::write(dir.join("slots"), &slots_first).unwrap();
    assert!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()
            .len()
            <= 1
    );

    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    put_live(&mut mp, &t1, 1, 400);
    mp.slots[SLOTS_HEADER + 12..SLOTS_HEADER + 16].copy_from_slice(&88u32.to_le_bytes());
    assert!(!mp
        .load_live_txs()
        .unwrap_err()
        .to_string()
        .contains("live slot body range"));
    mp.slots[SLOTS_HEADER + 12..SLOTS_HEADER + 16].copy_from_slice(&87u32.to_le_bytes());
    assert!(mp
        .load_live_txs()
        .unwrap_err()
        .to_string()
        .contains("live slot body range"));
}

/// Incremental `persist_due` only appends the dirty body tail and only pwrites
/// new LIVE slots without rewriting trailing slot bytes.
#[test]
fn incremental_body_and_slot_only_persist_due() {
    let (t1, t2, t3) = (
        Txid::from_byte_array([0x01; 32]),
        Txid::from_byte_array([0x02; 32]),
        Txid::from_byte_array([0x03; 32]),
    );

    // 1. Body tail append leaves earlier payload bytes untouched.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    mp.set_now_ms(0);
    put_live(&mut mp, &t1, 1, 400);
    mp.set_now_ms(PERSIST_INTERVAL_MS);
    mp.persist_due().unwrap();
    let first_end = mp.body_persisted_len();
    let body_after_first = fs::read(dir.join("tx.body")).unwrap();
    put_live(&mut mp, &t2, 2, 400);
    mp.set_now_ms(PERSIST_INTERVAL_MS * 2);
    mp.persist_due().unwrap();
    let body_after_second = fs::read(dir.join("tx.body")).unwrap();
    assert_eq!(
        &body_after_second[BODY_HEADER..first_end as usize],
        &body_after_first[BODY_HEADER..]
    );
    drop(mp);
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()
            .len(),
        2
    );

    // 2. persist_due pwrites only new live slots and preserves sentinel byte past slot 2.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    mp.set_now_ms(0);
    put_live(&mut mp, &t1, 1, 400);
    mp.set_now_ms(PERSIST_INTERVAL_MS);
    mp.persist_due().unwrap();
    put_live(&mut mp, &t2, 2, 400);
    put_live(&mut mp, &t3, 3, 400);
    let past = SLOTS_HEADER + 3 * SLOT_REC;
    {
        let mut slots = OpenOptions::new()
            .write(true)
            .open(dir.join("slots"))
            .unwrap();
        slots.seek(SeekFrom::Start(past as u64)).unwrap();
        slots.write_all(&[0xab]).unwrap();
        slots.sync_all().unwrap();
    }
    mp.testing_set_slot_cap(mp.live_count());
    mp.set_now_ms(PERSIST_INTERVAL_MS * 2);
    mp.persist_due().unwrap();
    let on_disk = fs::read(dir.join("slots")).unwrap();
    assert_eq!(on_disk[past], 0xab);
    assert_eq!(
        (
            on_disk[SLOTS_HEADER + SLOT_REC],
            on_disk[SLOTS_HEADER + 2 * SLOT_REC]
        ),
        (SLOT_LIVE, SLOT_LIVE)
    );
    drop(mp);
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()
            .len(),
        3
    );
}

/// Compact temp cleanup, crash between slots rename and meta write, and
/// out-of-range live slot rejection during compact.
#[test]
fn compact_tmps_crash_before_meta_and_bad_body_range() {
    // 1. Leftover tx.body.tmp and slots.tmp are discarded on open.
    let dir = tmp_dir();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.flush().unwrap();
    }
    fs::copy(dir.join("tx.body"), dir.join("tx.body.tmp")).unwrap();
    fs::copy(dir.join("slots"), dir.join("slots.tmp")).unwrap();
    let mp = Mempool::open_or_create(&dir).unwrap();
    assert!(!dir.join("tx.body.tmp").exists() && !dir.join("slots.tmp").exists());
    mp.load_live_txs().unwrap();

    // 2. Crash after slots rename before meta update still loads packed survivor.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    put_live(&mut mp, &Txid::from_byte_array([0x01; 32]), 1, 400);
    put_live(&mut mp, &Txid::from_byte_array([0x02; 32]), 1, 400);
    mp.flush().unwrap();
    assert_eq!(mp.live_count(), 2);
    let meta_before = fs::read(dir.join("meta")).unwrap();
    mp.mark_slot_dead(0).unwrap();
    mp.compact().unwrap();
    drop(mp);
    fs::write(dir.join("meta"), &meta_before).unwrap();
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()
            .len(),
        1
    );

    // 3. Compact accepts prefix-sized span inside body and rejects range past logical EOF.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    put_live(&mut mp, &Txid::from_byte_array([0xa1; 32]), 1, 400);
    mp.slots[SLOTS_HEADER + 12..SLOTS_HEADER + 16]
        .copy_from_slice(&(BODY_TX_PREFIX as u32).to_le_bytes());
    assert_eq!(mp.compact().unwrap().0, 1);

    put_live(&mut mp, &Txid::from_byte_array([0xa2; 32]), 1, 400);
    let past = (mp.body_logical_len().unwrap() as u32).saturating_add(8);
    mp.slots[SLOTS_HEADER + 12..SLOTS_HEADER + 16].copy_from_slice(&past.to_le_bytes());
    assert!(matches!(
        mp.compact(),
        Err(MempoolError::Corrupt("live slot body range"))
    ));
}

/// Monotone flush generations and `abandon_live` across reopen (both single
/// slot and pinned full multi-slot table).
#[test]
fn flush_generation_and_abandon_live_reopen_neighborhood() {
    let dir1 = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir1).unwrap();
    for i in 1..=5 {
        mp.flush().unwrap();
        assert_eq!(mp.generation(), i);
    }
    drop(mp);
    let mut mp = Mempool::open_or_create(&dir1).unwrap();
    assert_eq!(mp.generation(), 5);
    put_live(&mut mp, &Txid::from_byte_array([0x22; 32]), 1, 400);
    mp.flush().unwrap();
    assert_eq!((mp.live_count(), mp.abandon_live().unwrap()), (1, 1));
    drop(mp);
    let mp = Mempool::open_or_create(&dir1).unwrap();
    assert!(mp.live_count() == 0 && mp.load_live_txs().unwrap().is_empty());

    let dir2 = tmp_dir();
    let mut mp2 = Mempool::open_or_create(&dir2).unwrap();
    put_live(&mut mp2, &Txid::from_byte_array([0x81; 32]), 1, 400);
    put_live(&mut mp2, &Txid::from_byte_array([0x82; 32]), 1, 400);
    mp2.flush().unwrap();
    mp2.testing_set_slot_cap(mp2.live_count());
    assert_eq!(mp2.abandon_live().unwrap(), 2);
    drop(mp2);
    let mp2 = Mempool::open_or_create(&dir2).unwrap();
    assert!(mp2.live_count() == 0 && mp2.load_live_txs().unwrap().is_empty());
}

/// Legacy tiny slot table must grow instead of returning Corrupt("slot table full").
#[test]
fn full_live_table_grows_not_corrupt() {
    let dir = tmp_dir();
    let tiny = 4u32;
    {
        let mut meta = [0u8; META_LEN];
        write_meta_bytes(&mut meta, 0, tiny, 0, 0);
        fs::write(dir.join("meta"), meta).unwrap();
        let mut slots = vec![0u8; SLOTS_HEADER + (tiny as usize) * SLOT_REC];
        slots[0..4].copy_from_slice(&MEM_MAGIC);
        slots[4..6].copy_from_slice(&MEM_SCHEMA.to_le_bytes());
        slots[8..12].copy_from_slice(&tiny.to_le_bytes());
        fs::write(dir.join("slots"), &slots).unwrap();
        let mut body = vec![0u8; BODY_HEADER];
        body[0..4].copy_from_slice(&MEM_MAGIC);
        body[4..6].copy_from_slice(&MEM_SCHEMA.to_le_bytes());
        body[8..16].copy_from_slice(&(BODY_HEADER as u64).to_le_bytes());
        fs::write(dir.join("tx.body"), &body).unwrap();
    }
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    assert_eq!(mp.meta().slot_cap, tiny);
    for i in 0..tiny {
        let mut tid = [0u8; 32];
        tid[0] = i as u8 + 1;
        put_live(&mut mp, &Txid::from_byte_array(tid), 1, 400);
    }
    assert!(!mp.has_free_slot());
    let tid5 = Txid::from_byte_array([0x55; 32]);
    let tx = tiny_tx();
    assert!(mp
        .append_live_tx(
            &tx,
            &tid5,
            &tx.compute_wtxid(),
            1,
            400,
            0,
            1_700_000_000,
            &[]
        )
        .is_ok());
    assert_eq!((mp.meta().slot_cap, mp.live_count()), (16_388, tiny + 1));
    drop(mp);
    assert_eq!(fs::metadata(dir.join("slots")).unwrap().len(), 786_640);
    let mp = Mempool::open_or_create(&dir).unwrap();
    assert_eq!(
        (mp.meta().slot_cap, mp.load_live_txs().unwrap().len()),
        (16_388, 4)
    );
    assert!(!format!("{:?}", MempoolError::Full).contains("corrupt"));
}

#[test]
fn open_or_init_meta_reads_written_fields_and_rejects_bad_files() {
    let dir = tmp_dir();
    let path = dir.join("meta");
    let mut buf = [0u8; META_LEN];
    write_meta_bytes(&mut buf, 17, 8, 3, 1);
    fs::write(&path, buf).unwrap();
    let (_, gen, cap, live, schema, flags) = open_or_init_meta(&path).unwrap();
    assert_eq!((gen, cap, live, schema, flags), (17, 8, 3, MEM_SCHEMA, 1));
    for bad_cap in [0u32, MAX_SLOT_CAP + 1] {
        write_meta_bytes(&mut buf, 1, bad_cap, 0, 0);
        fs::write(&path, buf).unwrap();
        assert!(
            matches!(open_or_init_meta(&path), Err(MempoolError::Corrupt(m)) if m.contains("slot_cap range"))
        );
    }
    let mut junk = [0u8; META_LEN];
    junk[0..4].copy_from_slice(b"BAD!");
    fs::write(&path, junk).unwrap();
    assert!(matches!(
        open_or_init_meta(&path),
        Err(MempoolError::BadMagic)
    ));
    fs::write(&path, b"rBMP").unwrap();
    assert!(matches!(
        open_or_init_meta(&path),
        Err(MempoolError::Io { .. })
    ));
    let (_, gen, cap, live, schema, flags) = open_or_init_meta(&dir.join("missing-meta")).unwrap();
    assert_eq!(
        (gen, cap, live, schema, flags),
        (0, DEFAULT_SLOT_CAP, 0, MEM_SCHEMA, 0)
    );
}

#[test]
fn mempool_slot_record_accessors_cap_and_body_len_neighborhood() {
    assert!(Mempool::adjacent_slot_records(64, 64));
    assert!(!Mempool::adjacent_slot_records(64, 112));

    let mut body = vec![0u8; BODY_HEADER];
    body[8..16].copy_from_slice(&24u64.to_le_bytes());
    body.extend_from_slice(&[0u8; 8]);
    assert_eq!(body_logical_len(&body).unwrap(), 24);
    assert!(matches!(
        body_logical_len(&body[..8]),
        Err(MempoolError::Corrupt("body too short"))
    ));
    body[8..16].copy_from_slice(&4u64.to_le_bytes());
    assert!(matches!(
        body_logical_len(&body),
        Err(MempoolError::Corrupt("body logical len"))
    ));

    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let tx = tiny_tx();
    let (tid0, tid1) = (tx.compute_txid(), Txid::from_byte_array([0xb2; 32]));
    let s0 = mp
        .append_live_tx(&tx, &tid0, &tx.compute_wtxid(), 15, 80, 0, 11, &[])
        .unwrap();
    let s1 = mp
        .append_live_tx(&tx, &tid1, &tx.compute_wtxid(), 1, 80, 0, 22, &[])
        .unwrap();
    assert_eq!(
        (mp.live_accept_secs(s0), mp.live_accept_secs(s1)),
        (Some(11), Some(22))
    );
    mp.set_slot_trust_kept(s1, true);
    let live = mp.load_live_txs().unwrap();
    let r0 = live.iter().find(|t| t.slot == s0).unwrap();
    let r1 = live.iter().find(|t| t.slot == s1).unwrap();
    assert_eq!(
        (live.len(), r0.packed.txid, r0.packed.fee_sat, r0.trust_kept),
        (2, tid0, 15, false)
    );
    assert_eq!((r1.packed.txid, r1.trust_kept), (tid1, true));
    let fit = ((mp.slots.len() - SLOTS_HEADER) / SLOT_REC) as u32;
    mp.testing_set_slot_cap(fit);
    assert_eq!(mp.meta().slot_cap, fit);
}

#[test]
#[should_panic(expected = "slot image is shorter than cap")]
fn slot_cap_refuses_one_past_the_image() {
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let fit = ((mp.slots.len() - SLOTS_HEADER) / SLOT_REC) as u32;
    mp.testing_set_slot_cap(fit + 1);
}

#[cfg(debug_assertions)]
fn assert_io_errno_positive<T>(res: Result<T, MempoolError>) {
    assert!(
        matches!(res, Err(MempoolError::Io { source, .. }) if source.raw_os_error().is_some_and(|n| n > 0)),
        "expected MempoolError::Io with positive raw os error"
    );
}

#[cfg(debug_assertions)]
fn arm_fail_next_guard_write(
    mp: &Mempool,
) -> (
    rbitcoin_store::io_handle::FaultGuard,
    rbitcoin_store::io_handle::FaultGuard,
) {
    use rbitcoin_store::io_handle::{arm_fail_pwrite, FaultGuard, IoHandle};
    let slots = IoHandle::from_file(&mp.slots_file);
    let meta = IoHandle::from_file(&mp.meta_file);
    arm_fail_pwrite(slots, 1);
    arm_fail_pwrite(meta, 1);
    (FaultGuard::handle(slots), FaultGuard::handle(meta))
}

/// Fault-injection tests for sigop cross-sector sync and slot-growth durability.
#[cfg(debug_assertions)]
#[test]
fn debug_sigop_sync_and_slot_growth_sync_faults() {
    use rbitcoin_store::io_handle::{arm_fail_sync, FaultGuard, IoHandle};

    // 1. Failed low-sector sync leaves high sector 0xFF so cost reads None.
    let dir = tmp_dir();
    let tid = cross_sector_sigop_pool(&dir);
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let live = mp.load_live_txs().unwrap();
    assert_eq!(live[0].packed.txid, tid);
    let res = {
        let h = IoHandle::from_file(&mp.body_file);
        let _g = FaultGuard::handle(h);
        arm_fail_sync(h, 1);
        mp.set_sigop_cost(live[0].slot, 0x0400)
    };
    assert_io_errno_positive(res);
    drop(mp);
    assert_eq!(
        &fs::read(dir.join("tx.body")).unwrap()[512..518],
        &[0xFFu8; 6]
    );
    assert_eq!(
        Mempool::open_or_create(&dir)
            .unwrap()
            .load_live_txs()
            .unwrap()[0]
            .packed
            .sigop_cost,
        None
    );

    // 2. Slot growth commit does not leave a stale death on a reused slot.
    let dir = tmp_dir();
    let (old, new, extra) = (
        Txid::from_byte_array([0xE1; 32]),
        Txid::from_byte_array([0xE2; 32]),
        Txid::from_byte_array([0xE3; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.testing_set_slot_cap(1);
        let slot = put_live(&mut mp, &old, 1, 400);
        mp.flush().unwrap();
        mp.mark_slot_dead(slot).unwrap();
        assert_eq!(put_live(&mut mp, &new, 2, 400), slot);
        assert_ne!(put_live(&mut mp, &extra, 3, 400), slot);
        mp.sync_deaths().unwrap();
    }
    let ids = live_ids(&dir);
    assert!(ids.contains(&new) && !ids.contains(&old));

    // 3. Failed grow_slots sync forces retry sync on flush; death sync never publishes unsynced cap.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    {
        let h = IoHandle::from_file(&mp.slots_file);
        let _g = FaultGuard::handle(h);
        arm_fail_sync(h, 2);
        assert_io_errno_positive(mp.grow_slots());
        assert!(!dir.join("guard/flush").exists());
        assert!(mp.flush().is_err());
        assert!(!dir.join("guard/flush").exists());
    }
    mp.flush().unwrap();

    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let slot = put_live(&mut mp, &Txid::from_byte_array([0xCA; 32]), 1, 400);
    mp.flush().unwrap();
    let synced_len = fs::metadata(dir.join("slots")).unwrap().len();
    {
        let h = IoHandle::from_file(&mp.slots_file);
        let _g = FaultGuard::handle(h);
        arm_fail_sync(h, 2);
        assert!(mp.grow_slots().is_err());
        mp.mark_slot_dead(slot).unwrap();
        assert!(mp.sync_deaths().is_err());
    }
    std::mem::forget(mp);
    OpenOptions::new()
        .write(true)
        .open(dir.join("slots"))
        .unwrap()
        .set_len(synced_len)
        .unwrap();
    Mempool::open_or_create(&dir).expect("meta must not outrun durable slots len");
}

/// Fault-injection tests proving queued deaths on a reused slot are retired by
/// committed `flush`, `persist_due`, and replayed-mark `sync_deaths`.
#[cfg(debug_assertions)]
#[test]
fn debug_committed_flush_persist_and_replay_retire_queued_deaths() {
    use rbitcoin_mempool::store::fail_next_mempool_body_adopt;

    for (tag, use_persist_due, via_guard_replay) in [
        (0xC1u8, false, false),
        (0xC5u8, true, false),
        (0xC8u8, true, true),
    ] {
        let dir = tmp_dir();
        let old = Txid::from_byte_array([tag; 32]);
        let new = Txid::from_byte_array([tag + 1; 32]);
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let slot = put_live(&mut mp, &old, 1, 400);
        mp.flush().unwrap();
        mp.mark_slot_dead(slot).unwrap();
        assert_eq!(put_live(&mut mp, &new, 2, 400), slot);
        if use_persist_due {
            mp.set_now_ms(PERSIST_INTERVAL_MS);
            if via_guard_replay {
                let _g = arm_fail_next_guard_write(&mp);
                assert!(mp.persist_due().is_err());
            } else {
                fail_next_mempool_body_adopt(&dir);
                assert!(mp.persist_due().is_err());
            }
        } else {
            fail_next_mempool_body_adopt(&dir);
            assert!(mp.flush().is_err());
        }
        mp.sync_deaths().unwrap();
        if via_guard_replay {
            std::mem::forget(mp);
        } else {
            drop(mp);
        }
        let ids = live_ids(&dir);
        assert!(ids.contains(&new) && !ids.contains(&old), "tag={tag:#x}");
    }
}

/// Fault-injection tests for body-before-mark ordering and invisible arm
/// failures (retry and interleaved death-mark settlement still publish the admit).
#[cfg(debug_assertions)]
#[test]
fn debug_guard_arm_body_order_and_invisible_arm_retry() {
    // 1. Body length lands before guard/flush; mark does not image tx.body.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    mp.set_now_ms(0);
    put_live(&mut mp, &Txid::from_byte_array([0xB7; 32]), 1, 400);
    let logical = u64::from_le_bytes(mp.body[8..16].try_into().unwrap());
    mp.set_now_ms(PERSIST_INTERVAL_MS);
    {
        let _g = arm_fail_next_guard_write(&mp);
        assert_io_errno_positive(mp.persist_due());
    }
    let mark = fs::read(dir.join("guard/flush")).unwrap();
    assert!(!mark.windows(7).any(|w| w == b"tx.body"));
    assert_eq!(
        u64::from_le_bytes(
            fs::read(dir.join("tx.body")).unwrap()[8..16]
                .try_into()
                .unwrap()
        ),
        logical
    );
    drop(mp);

    // 2. Invisible arm failure (and interleaved death-mark settle) still publishes second admit.
    for with_death_mark in [false, true] {
        let dir = tmp_dir();
        let (first, second) = (
            Txid::from_byte_array([0xE0; 32]),
            Txid::from_byte_array([0xE1; 32]),
        );
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let first_slot = put_live(&mut mp, &first, 1, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
        put_live(&mut mp, &second, 2, 400);
        let guard = dir.join("guard");
        let _ = fs::remove_dir_all(&guard);
        fs::write(&guard, b"x").unwrap();
        mp.set_now_ms(PERSIST_INTERVAL_MS * 2);
        assert!(mp.persist_due().is_err());
        assert!(!dir.join("guard/flush").exists());
        fs::remove_file(&guard).unwrap();
        if with_death_mark {
            mp.mark_slot_dead(first_slot).unwrap();
            {
                let _g = arm_fail_next_guard_write(&mp);
                assert!(mp.sync_deaths().is_err());
            }
            assert!(dir.join("guard/flush").is_file());
        }
        mp.set_now_ms(PERSIST_INTERVAL_MS * 3);
        mp.persist_due().unwrap();
        std::mem::forget(mp);
        let ids = live_ids(&dir);
        assert_eq!(ids.contains(&first), !with_death_mark);
        assert!(ids.contains(&second));
    }
}

/// Fault-injection tests ensuring removals supersede pending admit marks (both
/// before write and after rename) as well as marks settled by a later commit.
#[cfg(debug_assertions)]
#[test]
fn debug_removal_supersedes_pending_and_settled_admit_marks() {
    use rbitcoin_store::io_handle::{arm_fail_dir_sync_after, FaultGuard};

    for (tag, after_rename) in [(0xD1u8, false), (0xD5u8, true)] {
        let dir = tmp_dir();
        let gone = Txid::from_byte_array([tag; 32]);
        {
            let mut mp = Mempool::open_or_create(&dir).unwrap();
            mp.set_now_ms(0);
            let slot = put_live(&mut mp, &gone, 1, 400);
            mp.set_now_ms(PERSIST_INTERVAL_MS);
            if after_rename {
                let _g = FaultGuard::thread();
                arm_fail_dir_sync_after(1, 1);
                assert!(mp.persist_due().is_err());
            } else {
                let _g = arm_fail_next_guard_write(&mp);
                assert!(mp.persist_due().is_err());
            }
            assert!(dir.join("guard/flush").is_file());
            mp.mark_slot_dead(slot).unwrap();
            mp.sync_deaths().unwrap();
        }
        assert!(!live_ids(&dir).contains(&gone));
    }

    // Settled by an earlier death sync, then removed: stays dead across reopen.
    let dir = tmp_dir();
    let (durable, gone) = (
        Txid::from_byte_array([0xF5; 32]),
        Txid::from_byte_array([0xF6; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let first = put_live(&mut mp, &durable, 1, 400);
        mp.flush().unwrap();
        let slot = put_live(&mut mp, &gone, 1, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        {
            let _g = arm_fail_next_guard_write(&mp);
            assert!(mp.persist_due().is_err());
        }
        mp.mark_slot_dead(first).unwrap();
        mp.sync_deaths().unwrap();
        mp.mark_slot_dead(slot).unwrap();
        mp.sync_deaths().unwrap();
    }
    let ids = live_ids(&dir);
    assert!(!ids.contains(&durable) && !ids.contains(&gone));
}

/// Fault-injection tests for cross-page armed images, torn slots-page recovery,
/// multi-page retry persist, and latched compact refusal after failed mark dir sync.
#[cfg(debug_assertions)]
#[test]
fn debug_torn_page_death_flush_retry_and_latched_compact() {
    use rbitcoin_store::page_guard::fail_next_mark_dir_sync;

    // 1. Cross-page slot 170: death flush preserves page-8192 armed admit image.
    let dir = tmp_dir();
    let (first, late) = (
        Txid::from_byte_array([0xE0; 32]),
        Txid::from_byte_array([0xEF; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        assert_eq!(put_live(&mut mp, &first, 1, 400), 0);
        for i in 1..170u32 {
            let mut id = [0xE1; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            put_live(&mut mp, &Txid::from_byte_array(id), 1, 400);
        }
        mp.flush().unwrap();
        assert_eq!(put_live(&mut mp, &late, 1, 400), 170);
        let at = SLOTS_HEADER + 170 * SLOT_REC;
        assert_eq!(at, 8176);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        {
            let _g = arm_fail_next_guard_write(&mp);
            assert!(mp.persist_due().is_err());
        }
        let mut slots = OpenOptions::new()
            .write(true)
            .open(dir.join("slots"))
            .unwrap();
        slots.seek(SeekFrom::Start(at as u64)).unwrap();
        slots.write_all(&mp.slots[at..8192]).unwrap();
        drop(slots);
        mp.mark_slot_dead(0).unwrap();
        mp.sync_deaths().unwrap();
    }
    let ids = live_ids(&dir);
    assert!(!ids.contains(&first) && ids.contains(&late));

    // 2. Torn first page of slots restores cleanly from guard/flush on open.
    let dir = tmp_dir();
    let (t1, t2) = (
        Txid::from_byte_array([0x01; 32]),
        Txid::from_byte_array([0x02; 32]),
    );
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        put_live(&mut mp, &t1, 1, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
        put_live(&mut mp, &t2, 2, 400);
        mp.set_now_ms(PERSIST_INTERVAL_MS * 2);
        {
            let _g = arm_fail_next_guard_write(&mp);
            assert!(mp.persist_due().is_err());
        }
        assert!(dir.join("guard/flush").is_file());
    }
    let mut slots = OpenOptions::new()
        .write(true)
        .open(dir.join("slots"))
        .unwrap();
    slots.seek(SeekFrom::Start(0)).unwrap();
    slots.write_all(&[0xA5; 4096]).unwrap();
    slots.sync_all().unwrap();
    drop(slots);
    let ids = live_ids(&dir);
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&t2) && !dir.join("guard/flush").exists());

    // 3. Retried persist across two body pages keeps every admit.
    let dir = tmp_dir();
    let mut expected = Vec::new();
    {
        let mut mp = Mempool::open_or_create(&dir).unwrap();
        mp.set_now_ms(0);
        let first = Txid::from_byte_array([0xB0; 32]);
        put_live(&mut mp, &first, 1, 400);
        expected.push(first);
        mp.set_now_ms(PERSIST_INTERVAL_MS);
        mp.persist_due().unwrap();
        let mut n = 1u32;
        while mp.body_logical_len().unwrap() < 2 * 4096 {
            let mut id = [0xB1; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            let txid = Txid::from_byte_array(id);
            put_live(&mut mp, &txid, 1, 400);
            expected.push(txid);
            n += 1;
        }
        mp.set_now_ms(PERSIST_INTERVAL_MS * 2);
        {
            let _g = arm_fail_next_guard_write(&mp);
            assert!(mp.persist_due().is_err());
        }
        mp.persist_due().expect("retry publishes admits");
    }
    let ids = live_ids(&dir);
    assert_eq!(ids.len(), expected.len());
    assert!(expected.iter().all(|id| ids.contains(id)));

    // 4. Failed guard/ dir sync after unlink latches files so compact refuses.
    let dir = tmp_dir();
    let mut mp = Mempool::open_or_create(&dir).unwrap();
    let gone = put_live(&mut mp, &Txid::from_byte_array([0xCB; 32]), 1, 400);
    put_live(&mut mp, &Txid::from_byte_array([0xCC; 32]), 1, 400);
    mp.flush().unwrap();
    mp.mark_slot_dead(gone).unwrap();
    let guard = dir.join("guard");
    fail_next_mark_dir_sync(&guard);
    assert!(mp.sync_deaths().is_err());
    assert!(!guard.join("flush").exists());
    assert!(mp
        .compact()
        .unwrap_err()
        .to_string()
        .contains("not durable"));
}
