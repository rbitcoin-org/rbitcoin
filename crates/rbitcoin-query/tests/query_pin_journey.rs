fn encoded_coinbase(q: &Query, witness: &[u8]) -> Vec<u8> {
    let ins = [InputRecord {
        prev_txid: [0u8; 32],
        parent: rbitcoin_store::InputParent::Coinbase,
        sequence: u32::MAX,
        script_sig: vec![],
        witness: vec![witness.to_vec()],
    }];
    let mut enc = Vec::new();
    q.store().txs.seqsigwit_codec().encoder().encode(&ins, &mut enc);
    enc
}

/// A query on a datadir as binaries before the compact encoding made it.
fn wide_query(label: &str) -> (rbitcoin_query::testutil::TempDir, Query) {
    let dir = rbitcoin_query::testutil::TempDir::labeled(label).expect("create temp dir");
    let layout = rbitcoin_store::StoreLayout::tiny(dir.path())
        .with_class_a(rbitcoin_store::ClassAFormat::Wide);
    let q = Query::open_or_create_layout(layout).expect("create store");
    (dir, q)
}

fn write_image(dir: &std::path::Path, name: &str, image: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, image).unwrap();
    path
}

fn roundtrip_slots(q: &Query, payloads: &[Vec<u8>], slot: u64) -> Vec<InputRecord> {
    let hash = [0x11u8; 32];
    let image =
        rbitcoin_query::build_image(&hash, payloads, q.store().txs.seqsigwit_codec()).unwrap();
    let path = write_image(q.store().path(), "image-roundtrip.ssw", &image);
    let n_tx = u32::try_from(payloads.len()).unwrap();
    rbitcoin_query::arm_retained_read_trace();
    let got = rbitcoin_query::read_slots(
        &path,
        &hash,
        n_tx,
        &[(slot, 1)],
        q.store().txs.seqsigwit_codec(),
    )
    .unwrap()
    .unwrap();
    let _ = std::fs::remove_file(path);
    got.into_iter().next().unwrap()
}

/// Locator boundaries (empty, u16 stride, overflow stride), zero-tx images
/// skipping checkpoint 0, and gapped slot reads not reusing the earlier span.
#[test]
fn seqsigwit_pin_image_stride_empty_and_gapped_slots() {
    let (_dir, q) = wide_query("pin-image-stride");
    let secret_payload = encoded_coinbase(&q, b"pin-image");
    let fit = 512 * 1024 - 8;
    let overflow = 512 * 1024;
    let hash = [0x22u8; 32];
    for (len, expect_ovf) in [(fit, 0u32), (overflow, 1), (overflow + 8, 1)] {
        let mut payload = secret_payload.clone();
        payload.resize(len, 0);
        let image = rbitcoin_query::build_image(&hash, &[payload], q.store().txs.seqsigwit_codec())
            .unwrap();
        assert_eq!(u32::from_le_bytes(image[12..16].try_into().unwrap()), expect_ovf);
        assert_eq!(u32::from_le_bytes(image[8..12].try_into().unwrap()), 1);
        let path = write_image(q.store().path(), "boundary.ssw", &image);
        let got =
            rbitcoin_query::read_slots(&path, &hash, 1, &[(0, 1)], q.store().txs.seqsigwit_codec())
                .unwrap()
                .unwrap();
        assert_eq!(got[0][0].witness, vec![b"pin-image".to_vec()]);
        let _ = std::fs::remove_file(path);
    }

    // Empty single-tx record.
    let empty =
        rbitcoin_query::build_image(&hash, &[Vec::new()], q.store().txs.seqsigwit_codec()).unwrap();
    assert_eq!(&empty[64..66], &1u16.to_le_bytes());
    assert_eq!(&empty[empty.len() - 8..], &[0u8; 8]);
    assert!(!empty.windows(8).any(|w| w == 7u64.to_le_bytes()));
    let path = write_image(q.store().path(), "empty.ssw", &empty);
    let got =
        rbitcoin_query::read_slots(&path, &hash, 1, &[(0, 0)], q.store().txs.seqsigwit_codec())
            .unwrap()
            .unwrap();
    assert!(got[0].is_empty());
    let _ = std::fs::remove_file(path);

    // Zero-tx image has no locator checkpoint.
    let zero_hash = [0x71u8; 32];
    let zero_img =
        rbitcoin_query::build_image(&zero_hash, &[], q.store().txs.seqsigwit_codec()).unwrap();
    let zero_path = write_image(q.store().path(), "zero.ssw", &zero_img);
    assert_eq!(
        rbitcoin_query::read_slots(
            &zero_path,
            &zero_hash,
            0,
            &[],
            &rbitcoin_store::SeqsigwitCodec::clear()
        )
        .unwrap(),
        Some(Vec::new())
    );

    // Gapped slots 0 and 2 do not reuse slot 0's span for slot 2.
    let gap_hash = [0x72u8; 32];
    let payloads: Vec<Vec<u8>> = [b"gap-a".as_slice(), b"gap-b".as_slice(), b"gap-c".as_slice()]
        .into_iter()
        .map(|witness| {
            let ins = [InputRecord {
                prev_txid: [0u8; 32],
                parent: rbitcoin_store::InputParent::Coinbase,
                sequence: u32::MAX,
                script_sig: vec![],
                witness: vec![witness.to_vec()],
            }];
            let mut enc = Vec::new();
            rbitcoin_store::SeqsigwitCodec::clear().encoder().encode(&ins, &mut enc);
            enc
        })
        .collect();
    let gap_img =
        rbitcoin_query::build_image(&gap_hash, &payloads, q.store().txs.seqsigwit_codec()).unwrap();
    let gap_path = write_image(q.store().path(), "gap.ssw", &gap_img);
    let got = rbitcoin_query::read_slots(
        &gap_path,
        &gap_hash,
        3,
        &[(0, 1), (2, 1)],
        &rbitcoin_store::SeqsigwitCodec::clear(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(got[0][0].witness, vec![b"gap-a".to_vec()]);
    assert_eq!(got[1][0].witness, vec![b"gap-c".to_vec()]);
}

/// Multi-window locators (1024/1025/2049), single-tx pread bound, bad `n_tx`
/// zero-allocation rejection, second-window overflow lookup, and skipping an
/// unsorted overflow table when not needed.
#[test]
fn seqsigwit_pin_locator_windows_bad_ntx_and_overflow_table_guards() {
    let (_dir, q) = wide_query("pin-image-windows");
    let small = encoded_coinbase(&q, b"a");
    let large = encoded_coinbase(&q, b"bbbb-larger-witness");
    let hash = [0x33u8; 32];
    for n in [1024usize, 1025, 2049] {
        let mut payloads = vec![small.clone(); n];
        payloads[n - 1] = large.clone();
        let image =
            rbitcoin_query::build_image(&hash, &payloads, q.store().txs.seqsigwit_codec()).unwrap();
        assert_eq!(u32::from_le_bytes(image[8..12].try_into().unwrap()) as usize, n);
        let path = write_image(q.store().path(), "windows.ssw", &image);
        rbitcoin_query::arm_retained_read_trace();
        let one = rbitcoin_query::read_slots(
            &path,
            &hash,
            n as u32,
            &[(n as u64 - 1, 1)],
            q.store().txs.seqsigwit_codec(),
        )
        .unwrap()
        .unwrap();
        let preads = rbitcoin_query::take_retained_body_preads();
        assert_eq!(one[0][0].witness, vec![b"bbbb-larger-witness".to_vec()]);
        let body_len = u64::from_le_bytes(image[16..24].try_into().unwrap());
        assert_eq!(preads.len(), 1);
        assert!(preads[0] < body_len, "one tx pread {preads:?} body {body_len}");
        let _ = std::fs::remove_file(path);
    }
    assert_eq!(roundtrip_slots(&q, &[small.clone(), large], 0)[0].witness, vec![b"a".to_vec()]);

    // Bad n_tx (wrong count and u32::MAX) allocates zero locator bytes.
    let bad_hash = [0x44u8; 32];
    let img =
        rbitcoin_query::build_image(&bad_hash, &[small], q.store().txs.seqsigwit_codec()).unwrap();
    let bad_path = write_image(q.store().path(), "bad-ntx.ssw", &img);
    rbitcoin_query::arm_retained_read_trace();
    let err = rbitcoin_query::read_slots(
        &bad_path,
        &bad_hash,
        2,
        &[(0, 1)],
        &rbitcoin_store::SeqsigwitCodec::clear(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert_eq!(rbitcoin_query::take_retained_loc_alloc_bytes(), 0);

    let mut huge = [0u8; 64];
    huge[0..8].copy_from_slice(b"rbtcssw1");
    huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    huge[24..56].copy_from_slice(&bad_hash);
    let huge_path = write_image(q.store().path(), "huge-ntx.ssw", &huge);
    rbitcoin_query::arm_retained_read_trace();
    let err = rbitcoin_query::read_slots(
        &huge_path,
        &bad_hash,
        u32::MAX,
        &[(0, 1)],
        &rbitcoin_store::SeqsigwitCodec::clear(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert_eq!(rbitcoin_query::take_retained_loc_alloc_bytes(), 0);

    // Slot 1024 (first slot of second locator window) reads its overflow row after checkpoint.
    let later_hash = [0x91u8; 32];
    let (n_tx, n_ovf, body_len) = (1025u32, 1u32, 8u64);
    let (loc, off, ovf) = (u64::from(n_tx) * 2, (u64::from(n_tx) / 1024) * 8, u64::from(n_ovf) * 12);
    let head = 64 + loc + off + ovf;
    let pad = (8 - (head % 8)) % 8;
    let mut later = vec![0u8; (head + pad + body_len) as usize];
    later[0..8].copy_from_slice(b"rbtcssw1");
    later[8..12].copy_from_slice(&n_tx.to_le_bytes());
    later[12..16].copy_from_slice(&n_ovf.to_le_bytes());
    later[16..24].copy_from_slice(&body_len.to_le_bytes());
    later[24..56].copy_from_slice(&later_hash);
    let ovf_at = (64 + loc + off) as usize;
    later[ovf_at..ovf_at + 8].copy_from_slice(&1024u64.to_le_bytes());
    later[ovf_at + 8..ovf_at + 12].copy_from_slice(&1u32.to_le_bytes());
    let later_path = write_image(q.store().path(), "later.ssw", &later);
    assert!(rbitcoin_query::read_slots(
        &later_path,
        &later_hash,
        n_tx,
        &[(1024, 0)],
        &rbitcoin_store::SeqsigwitCodec::clear()
    )
    .unwrap()
    .unwrap()[0]
        .is_empty());

    // In-body slot 0 must not open an unsorted overflow table.
    let uns_hash = [0x92u8; 32];
    let head = 64 + 2 + 2 * 12;
    let pad = (8 - (head % 8)) % 8;
    let mut uns = vec![0u8; (head + pad + 8) as usize];
    uns[0..8].copy_from_slice(b"rbtcssw1");
    uns[8..12].copy_from_slice(&1u32.to_le_bytes());
    uns[12..16].copy_from_slice(&2u32.to_le_bytes());
    uns[16..24].copy_from_slice(&8u64.to_le_bytes());
    uns[24..56].copy_from_slice(&uns_hash);
    uns[64..66].copy_from_slice(&1u16.to_le_bytes());
    uns[66..74].copy_from_slice(&2u64.to_le_bytes());
    uns[74..78].copy_from_slice(&1u32.to_le_bytes());
    uns[78..86].copy_from_slice(&1u64.to_le_bytes());
    uns[86..90].copy_from_slice(&1u32.to_le_bytes());
    let uns_path = write_image(q.store().path(), "unsorted.ssw", &uns);
    assert!(rbitcoin_query::read_slots(
        &uns_path,
        &uns_hash,
        1,
        &[(0, 0)],
        &rbitcoin_store::SeqsigwitCodec::clear()
    )
    .unwrap()
    .unwrap()[0]
        .is_empty());
}

/// Consecutive overflow slots roundtrip, duplicate overflow slot rejects,
/// unequal overflow rows resolve independently, and out-of-bounds overflow
/// strides fail before any body pread.
#[test]
fn seqsigwit_pin_overflow_pair_unequal_and_oob_stride() {
    let (_dir, q) = wide_query("pin-ovf-all");
    let secret = q.store().txs.store_secret();
    let overflow = 512 * 1024;

    // 1. Consecutive overflow pair roundtrips; duplicate slot index is corrupt.
    let mut first = encoded_coinbase(&q, b"ovf-a");
    let mut second = encoded_coinbase(&q, b"ovf-b");
    first.resize(overflow, 0);
    second.resize(overflow, 0);
    let hash = [0x55u8; 32];
    let image =
        rbitcoin_query::build_image(&hash, &[first, second], q.store().txs.seqsigwit_codec())
            .unwrap();
    assert_eq!(u32::from_le_bytes(image[12..16].try_into().unwrap()), 2);
    let path = write_image(q.store().path(), "ovf-pair.ssw", &image);
    let got = rbitcoin_query::read_slots(
        &path,
        &hash,
        2,
        &[(0, 1), (1, 1)],
        &rbitcoin_store::SeqsigwitCodec::masked(rbitcoin_store::ClassAFormat::Wide, secret.clone()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(got[0][0].witness, vec![b"ovf-a".to_vec()]);
    assert_eq!(got[1][0].witness, vec![b"ovf-b".to_vec()]);

    let mut dup = image;
    let row1 = 64 + 2 * 2 + 12;
    dup[row1..row1 + 8].copy_from_slice(&0u64.to_le_bytes());
    std::fs::write(&path, &dup).unwrap();
    let err = rbitcoin_query::read_slots(
        &path,
        &hash,
        2,
        &[(0, 1)],
        &rbitcoin_store::SeqsigwitCodec::masked(rbitcoin_store::ClassAFormat::Wide, secret.clone()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");

    // 2. Slot 1 shorter than slot 0 reads slot 1's own stride.
    let mut long = encoded_coinbase(&q, b"ovf-long");
    let mut short = encoded_coinbase(&q, b"ovf-short");
    long.resize(overflow + 8, 0);
    short.resize(overflow, 0);
    let uhash = [0x56u8; 32];
    let uimg = rbitcoin_query::build_image(&uhash, &[long, short], q.store().txs.seqsigwit_codec())
        .unwrap();
    assert_eq!(u32::from_le_bytes(uimg[12..16].try_into().unwrap()), 2);
    assert_ne!(
        u32::from_le_bytes(uimg[76..80].try_into().unwrap()),
        u32::from_le_bytes(uimg[88..92].try_into().unwrap())
    );
    let upath = write_image(q.store().path(), "ovf-unequal.ssw", &uimg);
    let ugot = rbitcoin_query::read_slots(
        &upath,
        &uhash,
        2,
        &[(1, 1)],
        &rbitcoin_store::SeqsigwitCodec::masked(rbitcoin_store::ClassAFormat::Wide, secret.clone()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ugot[0][0].witness, vec![b"ovf-short".to_vec()]);

    // 3. Overflow stride past body_len (body_len/8 + 1 and u32::MAX) fails with zero body preads.
    let mut bound = encoded_coinbase(&q, b"ovf-bound");
    bound.resize(overflow, 0);
    let bhash = [0x66u8; 32];
    let mut bimg =
        rbitcoin_query::build_image(&bhash, &[bound], q.store().txs.seqsigwit_codec()).unwrap();
    assert_eq!(u32::from_le_bytes(bimg[12..16].try_into().unwrap()), 1);
    let body_len = u64::from_le_bytes(bimg[16..24].try_into().unwrap());
    let strides_at = 64 + 2 + 8;
    let bpath = write_image(q.store().path(), "ovf-stride.ssw", &bimg);
    for bad_stride in [u32::try_from(body_len / 8).unwrap() + 1, u32::MAX] {
        bimg[strides_at..strides_at + 4].copy_from_slice(&bad_stride.to_le_bytes());
        std::fs::write(&bpath, &bimg).unwrap();
        rbitcoin_query::arm_retained_read_trace();
        let err = rbitcoin_query::read_slots(
            &bpath,
            &bhash,
            1,
            &[(0, 1)],
            &rbitcoin_store::SeqsigwitCodec::masked(rbitcoin_store::ClassAFormat::Wide, secret.clone()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("window miss"), "{err}");
        assert!(rbitcoin_query::take_retained_body_preads().is_empty());
    }
}

fn legacy_bin(q: &Query, height: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    for fk in q.block_tx_fks(Height(height)).unwrap() {
        let (_tx, ins, _outs) = q.store().get_tx_full(fk).unwrap();
        let mut enc = Vec::new();
        q.store().txs.seqsigwit_codec().encoder().encode(&ins, &mut enc);
        raw.extend_from_slice(&fk.get().unwrap().to_le_bytes());
        raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        raw.extend_from_slice(&enc);
    }
    raw
}

fn plant_legacy_bin_bytes(q: &Query, height: u32, bytes: &[u8]) {
    let path = q
        .store()
        .path()
        .join(format!("seqsigwit.window/{height}.bin"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
}

fn write_clear_legacy_bin(q: &Query, height: u32, wrong_script: bool) {
    let mut raw = Vec::new();
    for fk in q.block_tx_fks(Height(height)).unwrap() {
        let (_tx, mut ins, _outs) = q.store().get_tx_full(fk).unwrap();
        if wrong_script {
            ins[0].script_sig = vec![0x04, 1, 2, 3, 4];
        }
        let mut enc = Vec::new();
        rbitcoin_store::SeqsigwitCodec::clear().encoder().encode(&ins, &mut enc);
        raw.extend_from_slice(&fk.get().unwrap().to_le_bytes());
        raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        raw.extend_from_slice(&enc);
    }
    plant_legacy_bin_bytes(q, height, &raw);
}

fn reopen_after_flush(
    dir: &rbitcoin_query::testutil::TempDir,
    q: Query,
) -> Result<Query, QueryError> {
    let tip = q.tip_height().unwrap().0;
    q.store().sync_spend_durable(tip).unwrap();
    q.flush_for_shutdown().unwrap();
    drop(q);
    Query::open_or_create_tiny(dir.path())
}

fn connect_two_tx_block_7(
    q: &Query,
    cb_script: &[u8],
    cb_wit: &[u8],
    spend_script: &[u8],
    spend_wit: Option<&[u8]>,
) -> [u8; 32] {
    let mut hashes = Vec::new();
    let prev = connect_range(q, Fk::NULL, None, 7, b"pad", &mut hashes);
    let parent = hashes[6];
    let create_fk = Fk(q.store().txs.count() + 1);
    let (mut header, mut coinbase) = coinbase_block(7, prev, Some(parent));
    coinbase.inputs[0].script_sig = cb_script.to_vec();
    coinbase.inputs[0].witness = vec![cb_wit.to_vec()];
    bind_fixture_txid(&mut coinbase);
    let mut spend = coinbase.clone();
    spend.inputs = vec![InputRecord {
        prev_txid: coinbase.tx.txid,
        parent: rbitcoin_store::InputParent::Prevout { create_fk, vout: 0 },
        sequence: u32::MAX,
        script_sig: spend_script.to_vec(),
        witness: spend_wit.map(|w| vec![w.to_vec()]).unwrap_or_default(),
    }];
    spend.outputs = vec![OutputRecord::unspent(49_0000_0000, vec![0x00])];
    bind_fixture_txid(&mut spend);
    header.merkle_root = rbitcoin_store::merkle_root_from_txids(&[coinbase.tx.txid, spend.tx.txid]);
    header.hash = rbitcoin_store::block_header_hash(
        header.version,
        &parent,
        &header.merkle_root,
        header.timestamp,
        header.bits,
        header.nonce,
    );
    q.connect_block(Height(7), &header, &[coinbase, spend])
        .unwrap();
    header.hash
}

/// A tiny query whose `store.secret` starts with zero (forces legacy migration
/// to distinguish clear vs secret encoding using the multi-byte script).
fn wide_query_with_zero_secret(label: &str) -> (rbitcoin_query::testutil::TempDir, Query) {
    let (dir, q) = wide_query(label);
    drop(q);
    let mut secret = [0x5au8; 32];
    secret[0] = 0;
    std::fs::write(
        rbitcoin_store::store_secret::secret_path(dir.path()),
        secret,
    )
    .expect("write store.secret");
    let q = Query::open_or_create_tiny(dir.path()).expect("reopen store");
    assert_eq!(q.store().txs.store_secret().as_bytes()[0], 0);
    (dir, q)
}

/// Legacy `seqsigwit.window` migration: secret windows, disconnected legacy
/// `{tip+1}.bin`, stray subdirs, and 12-byte empty disconnected rows.
#[test]
fn seqsigwit_pin_migrates_secret_disconnected_dir_and_12b_windows() {
    // 1. Secret window migrates to .ssw and serves identical witness.
    let (dir, q) = wide_query("pin-migrate");
    let witness: &[u8] = b"migrated-witness";
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 8, witness, &mut hashes);
    let fk = q.block_tx_fks(Height(1)).unwrap()[0];
    for h in 0..=q.tip_height().unwrap().0 {
        plant_legacy_bin_bytes(&q, h, &legacy_bin(&q, h));
    }
    let q = reopen_after_flush(&dir, q).unwrap();
    assert!(!q.store().path().join("seqsigwit.window").exists());
    let path = q.store().path().join("seqsigwit.keep/1.ssw");
    assert!(path.is_file());
    let got = rbitcoin_query::read_slots(
        &path,
        &hashes[1],
        1,
        &[(0, 1)],
        q.store().txs.seqsigwit_codec(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(got[0][0].witness, vec![witness.to_vec()]);
    assert_eq!(q.store().get_tx_full(fk).unwrap().1[0].witness, vec![witness.to_vec()]);

    // 2. Disconnected {tip+1}.bin is copied before removing seqsigwit.window.
    let (dir, q) = wide_query("pin-migrate-disconnected");
    let disc_wit: &[u8] = b"migrate-disconnected";
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 9, disc_wit, &mut hashes);
    let hash8 = hashes[8];
    plant_legacy_bin_bytes(&q, 8, &legacy_bin(&q, 8));
    q.set_prune_seqsigwit(true).unwrap();
    assert_eq!(q.store().txs.seqsigwit_loc.count(), 0);
    std::fs::remove_file(q.store().path().join("seqsigwit.keep/8.ssw")).unwrap();
    q.disconnect_tip().unwrap();
    assert_eq!(q.tip_height(), Some(Height(7)));
    assert!(q.store().path().join("seqsigwit.window/8.bin").is_file());
    let q = reopen_after_flush(&dir, q).unwrap();
    assert_eq!(q.tip_height(), Some(Height(7)));
    assert!(q.store().path().join("seqsigwit.keep/8.ssw").is_file());
    assert!(!q.store().path().join("seqsigwit.window").exists());
    q.confirm_block(Height(8), &hash8).unwrap();
    q.clear_seqsigwit_ram_window();
    let fk8 = q.block_tx_fks(Height(8)).unwrap()[0];
    assert_eq!(witness_of(&q, fk8), vec![disc_wit.to_vec()]);

    // 3. Stray subdirectory in seqsigwit.window is ignored and cleaned up.
    let (dir, q) = wide_query("pin-legacy-dir");
    let legacy = q.store().path().join("seqsigwit.window");
    std::fs::create_dir_all(legacy.join("0.bin.tmp")).unwrap();
    q.flush_for_shutdown().unwrap();
    drop(q);
    let _q = Query::open_or_create_tiny(dir.path()).unwrap();
    assert!(!legacy.exists());

    // 4. Twelve-byte empty disconnected row is accepted as a valid empty row.
    let (dir, q) = wide_query("pin-legacy-12");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 8, b"twelve", &mut hashes);
    let mut raw = [0u8; 12];
    raw[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    plant_legacy_bin_bytes(&q, 8, &raw);
    let q = reopen_after_flush(&dir, q).unwrap();
    assert_eq!(q.tip_height(), Some(Height(7)));
    assert!(!q.store().path().join("seqsigwit.window").exists());
}

/// Multi-tx secret legacy windows: an empty second input does not poison
/// encoding voting, and two non-empty secret rows agree.
#[test]
fn seqsigwit_pin_migrates_two_tx_secret_windows() {
    // 1. Marked coinbase + empty spend input.
    let (dir, q) = wide_query("pin-migrate-empty");
    let h7 = connect_two_tx_block_7(&q, b"marked-script", b"marked-witness", b"", None);
    plant_legacy_bin_bytes(&q, 7, &legacy_bin(&q, 7));
    let q = reopen_after_flush(&dir, q).unwrap();
    let got = rbitcoin_query::read_slots(
        &q.store().path().join("seqsigwit.keep/7.ssw"),
        &h7,
        2,
        &[(0, 1)],
        q.store().txs.seqsigwit_codec(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(got[0][0].witness, vec![b"marked-witness".to_vec()]);
    assert_eq!(got[0][0].script_sig, b"marked-script");

    // 2. Two secret rows agreeing on encoding.
    let (dir, q) = wide_query("pin-migrate-two-secret");
    let h7 = connect_two_tx_block_7(
        &q,
        b"row-a-script",
        b"row-a-witness",
        b"row-b-script",
        Some(b"row-b-witness"),
    );
    plant_legacy_bin_bytes(&q, 7, &legacy_bin(&q, 7));
    let q = reopen_after_flush(&dir, q).unwrap();
    let got = rbitcoin_query::read_slots(
        &q.store().path().join("seqsigwit.keep/7.ssw"),
        &h7,
        2,
        &[(1, 1)],
        q.store().txs.seqsigwit_codec(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(got[0][0].script_sig, b"row-b-script");
    assert_eq!(got[0][0].witness, vec![b"row-b-witness".to_vec()]);
}

/// Clear legacy windows migrate cleanly after stem cut (including when
/// `store.secret[0] == 0`), while unknown-encoding windows fail open.
#[test]
fn seqsigwit_pin_migrates_clear_and_refuses_unknown_windows() {
    let witness: &[u8] = b"clear-window-witness";
    for (label, zero_secret) in [("pin-migrate-clear", false), ("pin-migrate-clear-zero", true)] {
        let (dir, q) = if zero_secret {
            wide_query_with_zero_secret(label)
        } else {
            wide_query(label)
        };
        let mut hashes = Vec::new();
        connect_range(&q, Fk::NULL, None, 8, witness, &mut hashes);
        let height = 7u32;
        write_clear_legacy_bin(&q, height, false);
        q.store().txs.cut_seqsigwit_stem_to_header().unwrap();
        assert_eq!(q.store().txs.seqsigwit_loc.count(), 0);
        q.persist_pruneheight(height - 1).unwrap();
        let q = reopen_after_flush(&dir, q).unwrap();
        if zero_secret {
            assert_eq!(q.store().txs.store_secret().as_bytes()[0], 0);
        }
        assert!(!q.store().path().join("seqsigwit.window").exists());
        q.clear_seqsigwit_ram_window();
        let fk = q.block_tx_fks(Height(height)).unwrap()[0];
        assert_eq!(witness_of(&q, fk), vec![witness.to_vec()]);
    }

    // Wrong script matches neither clear nor secret encoding: open refuses.
    let (dir, q) = wide_query("pin-migrate-unknown");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 8, b"unknown-window", &mut hashes);
    write_clear_legacy_bin(&q, 7, true);
    q.store().txs.cut_seqsigwit_stem_to_header().unwrap();
    q.persist_pruneheight(6).unwrap();
    let err = reopen_after_flush(&dir, q)
        .err()
        .expect("open copied a window whose encoding is unknown");
    assert!(err.to_string().contains("window miss"), "{err}");
}

/// Legacy migration skips files at or under the prune fence (including fences
/// above the tip) and copies disconnected files strictly above both.
#[test]
fn legacy_window_migration_respects_prune_fence() {
    // 1. Garbage file at the prune fence (height 4) is skipped.
    let (dir, q) = wide_query("legacy-at-prune");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 9, b"legacy-fence", &mut hashes);
    q.persist_pruneheight(4).unwrap();
    plant_legacy_bin_bytes(&q, 4, b"not-a-legacy-window");
    let q = reopen_after_flush(&dir, q).expect("a file at the fence is not copied");
    assert_eq!((q.tip_height(), q.pruneheight()), (Some(Height(8)), Some(Height(4))));
    assert!(!q.store().path().join("seqsigwit.window").exists());
    assert!(!q.store().path().join("seqsigwit.keep/4.ssw").exists());

    // 2. Garbage files at and under a fence above the tip (9, 10 with fence 10) are skipped.
    let (dir, q) = wide_query("legacy-under-fence");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 9, b"legacy-under", &mut hashes);
    q.persist_pruneheight(10).unwrap();
    plant_legacy_bin_bytes(&q, 9, b"not-a-legacy-window");
    plant_legacy_bin_bytes(&q, 10, b"not-a-legacy-window");
    let q = reopen_after_flush(&dir, q).expect("fenced heights above tip are not copied");
    assert_eq!((q.tip_height(), q.pruneheight()), (Some(Height(8)), Some(Height(10))));
    assert!(!q.store().path().join("seqsigwit.window").exists());
    assert!(!q.store().path().join("seqsigwit.keep/9.ssw").exists());
    assert!(!q.store().path().join("seqsigwit.keep/10.ssw").exists());

    // 3. Disconnected file strictly above both tip (7) and sidecar fence (1) is copied.
    let (dir, q) = wide_query("legacy-above-fence");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 9, b"above-fence", &mut hashes);
    plant_legacy_bin_bytes(&q, 8, &legacy_bin(&q, 8));
    q.set_prune_seqsigwit(true).unwrap();
    std::fs::remove_file(q.store().path().join("seqsigwit.keep/8.ssw")).unwrap();
    q.disconnect_tip().unwrap();
    assert_eq!(q.tip_height(), Some(Height(7)));
    q.persist_pruneheight(1).unwrap();
    let q = reopen_after_flush(&dir, q).expect("open copies a file above the fence");
    assert_eq!((q.tip_height(), q.pruneheight()), (Some(Height(7)), Some(Height(1))));
    assert!(q.store().path().join("seqsigwit.keep/8.ssw").is_file());
    assert!(!q.store().path().join("seqsigwit.window").exists());
}

/// Pin serving below the prune height, unpinning, missing unpin with tweaks on,
/// unpruned availability skipping the fence, and watermark-only stem reads.
#[test]
fn seqsigwit_pin_serve_unpin_missing_and_watermark_stem() {
    // 1. Unpruned availability skips fence; watermark without prune mode keeps stem above it.
    let (_dir, q) = temp_query("pin-watermark-stem");
    assert!(q.pruneheight().is_none());
    assert!(q.seqsigwit_available(Fk::NULL).unwrap());
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, &[0x71], &mut hashes);
    q.set_pruneheight(Some(Height(0))).unwrap();
    assert!(!q.store().prune_seqsigwit_mode());
    q.clear_seqsigwit_ram_window();
    let dropped = q.block_tx_fks(Height(0)).unwrap()[0];
    let dropped_tx = q.get_tx(dropped).unwrap();
    assert!(matches!(
        q.tx_input_at_fk(dropped, &dropped_tx, 0).unwrap_err(),
        StoreError::Pruned { height: 0 }
    ));
    let kept = q.block_tx_fks(Height(1)).unwrap()[0];
    assert_eq!(witness_of(&q, kept), vec![vec![0x71]]);

    // 2. Missing unpin returns Ok(false) even when tweaks would block an actual unpin.
    let (_dir, q) = temp_query("pin-missing-unpin");
    q.set_prune_seqsigwit(true).unwrap();
    q.set_sptweaks_enabled(true, Height(0)).unwrap();
    q.set_pruneheight(Some(Height(0))).unwrap();
    assert!(!q.seqsigwit_pin_contains(0));
    assert!(!q.unpin_seqsigwit_height(0).unwrap());
}

/// In-window and below-window pins serve from the keep file without touching
/// loc/tx.head/RAM stats, and unpinning restores `Pruned`.
#[test]
fn seqsigwit_pin_serves_below_the_window_and_unpin_drops_it() {
    let (_dir, q) = temp_query("pin-serve");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"pinned-witness", &mut hashes);
    let loc_before = q.store().txs.seqsigwit_loc.count();
    let head = q.store().path().join("tx.head");
    let head_before = std::fs::metadata(&head).ok().map(|m| m.len());
    let low = q.block_tx_fks(Height(0)).unwrap()[0];
    let high = q.block_tx_fks(Height(1)).unwrap()[0];
    let low_tx = q.get_tx(low).unwrap();
    let served = vec![q.tx_input_at_fk(low, &low_tx, 0).unwrap()];
    let stats_before = q.seqsigwit_ram_window_stats();
    q.set_pruneheight(Some(Height(0))).unwrap();
    q.persist_seqsigwit_spill_height(Height(0), &[(low, served.as_slice())])
        .unwrap();
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    assert_eq!(q.seqsigwit_pin_count(), 1);
    q.publish_seqsigwit_pin(1, hashes[1]).unwrap();
    assert_eq!(q.seqsigwit_pin_count(), 2);
    assert_eq!(q.seqsigwit_pin_hashes(), vec![hashes[0], hashes[1]]);
    assert_eq!(q.seqsigwit_pin_height_of(&hashes[0]), Some(0));
    assert_eq!(q.seqsigwit_pin_height_of(&hashes[1]), Some(1));
    assert_eq!(q.seqsigwit_pin_height_of(&[0xff; 32]), None);
    assert_eq!(q.seqsigwit_ram_window_stats(), stats_before);
    assert_eq!(q.store().txs.seqsigwit_loc.count(), loc_before);
    assert_eq!(std::fs::metadata(&head).ok().map(|m| m.len()), head_before);
    q.clear_seqsigwit_ram_window();
    assert_eq!(witness_of(&q, low), vec![b"pinned-witness".to_vec()]);
    assert_eq!(witness_of(&q, high), vec![b"pinned-witness".to_vec()]);
    q.require_seqsigwit_at(Height(0)).unwrap();
    assert!(q.unpin_seqsigwit_height(0).unwrap());
    assert!(!q.store().path().join("seqsigwit.keep/0.ssw").exists());
    assert!(q.store().path().join("seqsigwit.keep/1.ssw").is_file());
    assert!(matches!(
        q.tx_input_at_fk(low, &low_tx, 0).unwrap_err(),
        StoreError::Pruned { .. }
    ));
    assert!(!q.unpin_seqsigwit_height(0).unwrap());
    assert!(matches!(
        q.require_seqsigwit_at(Height(0)).unwrap_err(),
        StoreError::Pruned { .. }
    ));
}

/// Keep depths above 288 still evict RAM at 288, and tweak-gap advance requires
/// every height in the gap (both from 0 and above 0) to be pinned.
#[test]
fn seqsigwit_pin_depth_cap_and_tweak_gap_coverage() {
    // 1. Keep depth 576 still caps decoded RAM window at 288 heights.
    let (_dir, q) = temp_query("pin-ram-cap");
    q.set_prune_seqsigwit(true).unwrap();
    q.set_seqsigwit_keep_heights(576).unwrap();
    q.set_seqsigwit_ram_threshold_bytes(1 << 30).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 300, &[0x71], &mut hashes);
    let (heights, _, _, evictions) = q.seqsigwit_ram_window_stats();
    assert!(heights <= Query::SEQSIGWIT_KEEP_HEIGHTS as usize, "{heights}");
    assert!(evictions > 0, "the cache must evict before the keep depth");

    // 2. Tweak gap from height 0 (drop = 0..=1): both heights must be pinned; unpin refused.
    let (_dir, q) = temp_query("pin-tweak-gap");
    q.set_sptweaks_enabled(true, Height(0)).unwrap();
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    let n = Query::SEQSIGWIT_KEEP_HEIGHTS + 2;
    connect_range(&q, Fk::NULL, None, n, &[0x72], &mut hashes);
    assert_eq!((n - 1 - Query::SEQSIGWIT_KEEP_HEIGHTS, q.pruneheight()), (1, None));
    assert!(q.refuse_prune_advance_past_tweaks().unwrap_err().to_string().contains("does not cover"));
    q.publish_seqsigwit_pin(1, hashes[1]).unwrap();
    assert!(q.refuse_prune_advance_past_tweaks().unwrap_err().to_string().contains("does not cover"));
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.refuse_prune_advance_past_tweaks().expect("both heights pinned");
    q.apply_prune_seqsigwit_tip().unwrap();
    assert_eq!(q.pruneheight(), Some(Height(1)));
    assert!(q.unpin_seqsigwit_height(0).unwrap_err().to_string().contains("has not sealed"));
    assert!(q.seqsigwit_pin_contains(0));
    assert!(q.store().path().join("seqsigwit.keep/0.ssw").is_file());

    // 3. Tweak gap starting above 0 (origin = 2, drop = 3): needs heights 2 and 3.
    let (_dir, q) = temp_query("pin-tweak-gap-above");
    q.set_sptweaks_enabled(true, Height(2)).unwrap();
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    let n = Query::SEQSIGWIT_KEEP_HEIGHTS + 4;
    connect_range(&q, Fk::NULL, None, n, &[0x73], &mut hashes);
    assert_eq!(n - 1 - Query::SEQSIGWIT_KEEP_HEIGHTS, 3);
    q.publish_seqsigwit_pin(2, hashes[2]).unwrap();
    assert!(q.refuse_prune_advance_past_tweaks().unwrap_err().to_string().contains("does not cover"));
    q.publish_seqsigwit_pin(3, hashes[3]).unwrap();
    q.refuse_prune_advance_past_tweaks().expect("heights 2 and 3 cover the drop");
}

/// Sidecar format boundaries (empty header and ascending rows), missing-header
/// persist refusal, wrong-header-hash read refusal, and torn/mismatched keep
/// header publish refusal.
#[test]
fn seqsigwit_pin_sidecar_persist_wrong_hash_and_bad_header_guards() {
    // 1. 16-byte empty sidecar and 2-row ascending sidecar both decode cleanly on empty tip.
    for (label, count) in [("pin-empty-sidecar", 0u64), ("pin-ascending-sidecar", 2u64)] {
        let dir = rbitcoin_query::testutil::TempDir::labeled(label).unwrap();
        let q = Query::open_or_create_tiny(dir.path()).unwrap();
        q.flush_for_shutdown().unwrap();
        drop(q);
        let mut raw = Vec::new();
        raw.extend_from_slice(b"rbtcpin1");
        raw.extend_from_slice(&count.to_le_bytes());
        for height in 1u32..=(count as u32) {
            raw.extend_from_slice(&height.to_le_bytes());
            raw.extend_from_slice(&[0u8; 4]);
            raw.extend_from_slice(&[height as u8; 32]);
        }
        assert_eq!(raw.len(), 16 + count as usize * 40);
        std::fs::write(dir.path().join("seqsigwit.pins"), &raw).unwrap();
        let q = Query::open_or_create_tiny(dir.path()).unwrap();
        assert_eq!(q.seqsigwit_pin_count(), 0);
    }

    // 2. Persisting a spill for an unconfirmed height fails without creating a file.
    let (_dir, q) = temp_query("pin-persist-no-header");
    q.set_prune_seqsigwit(true).unwrap();
    let err = q.persist_seqsigwit_spill_height(Height(3), &[]).unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert!(!q.store().path().join("seqsigwit.keep/3.ssw").exists());

    // 3. Corrupted keep-file header hash is not served and torn/wrong headers fail publish.
    let (_dir, q) = temp_query("pin-bad-header");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 1, b"real-witness", &mut hashes);
    let path = q.store().path().join("seqsigwit.keep/0.ssw");
    let original = std::fs::read(&path).unwrap();
    let pins_path = q.store().path().join("seqsigwit.pins");
    assert!(!pins_path.exists());

    let mut torn = original.clone();
    torn.truncate(32);
    std::fs::write(&path, &torn).unwrap();
    let err = q.publish_seqsigwit_pin(0, hashes[0]).unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert!(!pins_path.exists() && q.seqsigwit_pin_count() == 0);

    let mut wrong = original.clone();
    wrong[24] ^= 0xff;
    std::fs::write(&path, &wrong).unwrap();
    let err = q.publish_seqsigwit_pin(0, hashes[0]).unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert!(!pins_path.exists());

    q.clear_seqsigwit_ram_window();
    let fk = q.block_tx_fks(Height(0)).unwrap()[0];
    let tx = q.get_tx(fk).unwrap();
    let err = q.tx_input_at_fk(fk, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    assert!(!err.to_string().contains("real-witness"));

    std::fs::write(&path, &original).unwrap();
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    assert_eq!(q.seqsigwit_pin_count(), 1);
}

/// With no confirm-write channel the request does not publish. IBD sends the
/// same publish/unpin to the confirm-write thread and waits for it.
#[test]
fn seqsigwit_pin_request_uses_the_confirm_write_channel() {
    let (_dir, q) = temp_query("pin-request-channel");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 1, &[0x41], &mut hashes);
    let hash = hashes[0];
    assert!(!q.confirm_write_attached());
    assert!(matches!(q.request_seqsigwit_pin(0, hash).unwrap_err(), StoreError::Cancelled(_)));
    assert_eq!(q.seqsigwit_pin_count(), 0);
    q.publish_seqsigwit_pin(0, hash).unwrap();
    assert_eq!(q.seqsigwit_pin_count(), 1);
    assert!(matches!(q.request_seqsigwit_unpin(0, None).unwrap_err(), StoreError::Cancelled(_)));
    assert_eq!(q.seqsigwit_pin_count(), 1);
    assert!(q.unpin_seqsigwit_height(0).unwrap());
    assert_eq!(q.seqsigwit_pin_count(), 0);

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    q.attach_confirm_write(tx);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| q.request_seqsigwit_pin(0, hash).unwrap());
        let msg = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("pin is a confirm-write item");
        let rbitcoin_query::ConfirmWriteMsg::Pin { height, hash: got, reply } = msg else {
            panic!("pin request arrived as another confirm-write item");
        };
        assert_eq!((height, got), (0, hash));
        reply.send(q.publish_seqsigwit_pin(height, got)).unwrap();
        worker.join().unwrap();
    });
    assert_eq!(q.seqsigwit_pin_count(), 1);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| q.request_seqsigwit_unpin(0, Some(hash)).unwrap());
        let msg = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("unpin is a confirm-write item");
        let rbitcoin_query::ConfirmWriteMsg::Unpin {
            height,
            expect,
            reply,
        } = msg
        else {
            panic!("unpin request arrived as another confirm-write item");
        };
        assert_eq!((height, expect), (0, Some(hash)), "the hash travels with the unpin");
        reply.send(q.unpin_seqsigwit_pin(height, expect)).unwrap();
        assert!(worker.join().unwrap());
    });
    assert_eq!(q.seqsigwit_pin_count(), 0);
    q.detach_confirm_write();
}

/// Header-read fault hook is thread-local, and an IO error reading a pinned
/// header during open preserves the sidecar and keep file without sweeping.
#[test]
fn seqsigwit_pin_header_read_hook_isolation_and_open_io_guard() {
    struct ClearHeaderFail;
    impl Drop for ClearHeaderFail {
        fn drop(&mut self) {
            Query::fail_header_reads_at_height(None);
        }
    }
    let _clear = ClearHeaderFail;

    // 1. Hook stays on the armed thread while another thread reads cleanly.
    let (_dir, q) = temp_query("pin-header-hook-thread");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 1, b"hook", &mut hashes);
    Query::fail_header_reads_at_height(Some(0));
    assert!(matches!(q.header_at_height(Height(0)).unwrap_err(), StoreError::Io { .. }));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            q.header_at_height(Height(0))
                .expect("another thread still reads the header");
        });
    });
    Query::fail_header_reads_at_height(None);
    q.header_at_height(Height(0)).unwrap();

    // 2. Open with a header-read IO error does not sweep the pin or keep file.
    let (dir, q) = temp_query("pin-open-header-io");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 8, b"open-pin", &mut hashes);
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.set_pruneheight(Some(Height(0))).unwrap();
    let root = q.store().path().to_path_buf();
    let pins_path = root.join("seqsigwit.pins");
    let keep = root.join("seqsigwit.keep/0.ssw");
    assert!(keep.is_file());
    let pins_before = std::fs::read(&pins_path).unwrap();
    let tip = q.tip_height().unwrap().0;
    q.store().sync_spend_durable(tip).unwrap();
    q.flush_for_shutdown().unwrap();
    drop(q);

    Query::fail_header_reads_at_height(Some(0));
    let opened = Query::open_or_create_tiny(dir.path());
    Query::fail_header_reads_at_height(None);
    let err = opened.err().expect("open treated header read error as stale pin");
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    assert_eq!(std::fs::read(&pins_path).unwrap(), pins_before);
    assert!(keep.is_file());

    let q = Query::open_or_create_tiny(dir.path()).unwrap();
    assert!(q.seqsigwit_pin_contains(0) && keep.is_file());
}

/// Disconnect refuses at or below prune height even when pinned, still shrinks
/// the seal and forgets the pin when the sidecar rename fails, and does not
/// revive a stale sidecar pin after reconnecting and pruning that height.
#[test]
fn seqsigwit_pin_disconnect_prune_fence_and_stale_sidecar_recovery() {
    // 1. Pin does not let disconnect cross the prune height.
    let (_dir, q) = temp_query("pin-disconnect-prune");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"pinned-reorg", &mut hashes);
    let tip = q.tip_height().unwrap();
    let fk = q.block_tx_fks(tip).unwrap()[0];
    let tx = q.get_tx(fk).unwrap();
    let served = vec![q.tx_input_at_fk(fk, &tx, 0).unwrap()];
    q.set_pruneheight(Some(tip)).unwrap();
    q.persist_seqsigwit_spill_height(tip, &[(fk, served.as_slice())])
        .unwrap();
    q.publish_seqsigwit_pin(tip.0, hashes[tip.0 as usize]).unwrap();
    assert!(matches!(
        q.disconnect_tip().unwrap_err(),
        StoreError::Pruned { height } if height == tip.0
    ));
    assert_eq!(q.tip_height(), Some(tip));
    assert!(q.seqsigwit_pin_contains(tip.0));
    assert!(q.store().path().join(format!("seqsigwit.keep/{}.ssw", tip.0)).is_file());

    // 2. Failed sidecar rename during disconnect still shrinks seal, unstrongs, and drops pin.
    let (_dir, q) = temp_query("pin-disconnect-seal");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"disconnect-pin", &mut hashes);
    let tip = q.tip_height().unwrap();
    assert_eq!(q.sealed_tip.get(), Some(tip));
    q.publish_seqsigwit_pin(tip.0, hashes[tip.0 as usize]).unwrap();
    let fk = q.block_tx_fks(tip).unwrap()[0];
    let pins = q.store().path().join("seqsigwit.pins");
    std::fs::remove_file(&pins).unwrap();
    std::fs::create_dir(&pins).unwrap();
    q.disconnect_tip().unwrap();
    assert_eq!(q.tip_height(), Some(Height(tip.0 - 1)));
    assert_eq!(q.sealed_tip.get(), q.tip_height());
    assert!(q.was_disconnected(&hashes[tip.0 as usize]));
    assert!(!q.store().is_confirmed_strong(fk).unwrap());
    assert!(!q.seqsigwit_pin_contains(tip.0));

    // 3. Stale sidecar left after failed rename is rewritten on reconnect+prune.
    let (_dir, q) = temp_query("pin-stale-sidecar");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"stale-pin", &mut hashes);
    let lost = q.tip_height().unwrap();
    let hash = hashes[lost.0 as usize];
    q.publish_seqsigwit_pin(lost.0, hash).unwrap();
    let pins = q.store().path().join("seqsigwit.pins");
    let saved = std::fs::read(&pins).unwrap();
    std::fs::remove_file(&pins).unwrap();
    std::fs::create_dir(&pins).unwrap();
    q.disconnect_tip().unwrap();
    assert!(!q.seqsigwit_pin_contains(lost.0));
    std::fs::remove_dir_all(&pins).unwrap();
    std::fs::write(&pins, &saved).unwrap();
    let (prev, parent) = resume(&q, &mut hashes);
    connect_range(&q, prev, Some(parent), 1, b"stale-pin", &mut hashes);
    assert_eq!((hashes[lost.0 as usize], q.tip_height()), (hash, Some(lost)));
    assert!(!q.seqsigwit_pin_contains(lost.0));
    q.set_pruneheight(Some(lost)).unwrap();
    assert_ne!(std::fs::read(&pins).unwrap(), saved);
    assert!(!q.store().path().join(format!("seqsigwit.keep/{}.ssw", lost.0)).exists());
}

/// Live pin drops immediately when the tip shrinks, including when the
/// sidecar write or confirmed tip-shrink flush subsequently fails.
#[cfg(debug_assertions)]
#[test]
fn seqsigwit_pin_disconnect_shrink_and_flush_faults() {
    // 1. Live pin is already dropped even if the sidecar write fails during disconnect.
    let (_dir, q) = temp_query("pin-drop-early");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"drop-early", &mut hashes);
    let lost = q.tip_height().unwrap().0;
    q.publish_seqsigwit_pin(lost, hashes[lost as usize]).unwrap();
    let pins = q.store().path().join("seqsigwit.pins");
    std::fs::remove_file(&pins).unwrap();
    std::fs::create_dir(&pins).unwrap();
    q.disconnect_tip().unwrap();
    assert!(!q.seqsigwit_pin_contains(lost));

    // 2. Tip shrink that lowers chain and then fails confirmed flush still drops the pin.
    let (_dir, q) = temp_query("pin-shrink-flush");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"shrink-flush", &mut hashes);
    let tip = q.tip_height().unwrap();
    q.publish_seqsigwit_pin(tip.0, hashes[tip.0 as usize]).unwrap();
    rbitcoin_store::io_handle::arm_fail_flush(q.store().confirmed.arr.file.io_handle(), 1);
    let err = q.disconnect_tip().unwrap_err();
    assert_ne!(q.tip_height(), Some(tip), "{err}");
    assert!(!q.seqsigwit_pin_contains(tip.0), "pin listed after tip moved: {err}");
}

/// Fault-injection guards on unpin and concurrent spill reads: dir-sync failure
/// and failed rollback both keep the RAM pin and rewrite the sidecar on flush,
/// while an unpin racing with a spill read reports absence (`None`) rather than
/// corruption.
#[cfg(debug_assertions)]
#[test]
fn seqsigwit_pin_unpin_sync_rollback_and_spill_read_race() {
    struct ClearHooks;
    impl Drop for ClearHooks {
        fn drop(&mut self) {
            rbitcoin_store::io_handle::disarm_thread();
            rbitcoin_query::set_seqsigwit_spill_read_hook_for_test(None);
        }
    }
    let _clear = ClearHooks;

    // 1. Dir-sync failure after rename leaves RAM pin intact; shutdown flush rewrites sidecar.
    let (_dir, q) = temp_query("pin-dir-sync");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"dir-sync-pin", &mut hashes);
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.set_pruneheight(Some(Height(0))).unwrap();
    let pins = q.store().path().join("seqsigwit.pins");
    let saved = std::fs::read(&pins).unwrap();
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    let err = q.unpin_seqsigwit_height(0).unwrap_err();
    rbitcoin_store::io_handle::disarm_thread();
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    assert!(q.seqsigwit_pin_contains(0));
    assert_ne!(std::fs::read(&pins).unwrap(), saved);
    q.flush_for_shutdown().unwrap();
    assert_eq!(std::fs::read(&pins).unwrap(), saved);

    // 2. Unlink + rollback both fail: RAM pin stays and shutdown flush restores sidecar.
    let (_dir, q) = temp_query("pin-rollback-dirty");
    q.set_prune_seqsigwit(true).unwrap();
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"rollback-pin", &mut hashes);
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.set_pruneheight(Some(Height(0))).unwrap();
    let pins = q.store().path().join("seqsigwit.pins");
    let saved = std::fs::read(&pins).unwrap();
    let keep = q.store().path().join("seqsigwit.keep/0.ssw");
    std::fs::remove_file(&keep).unwrap();
    std::fs::create_dir(&keep).unwrap();
    let _dir_sync = rbitcoin_store::io_handle::FaultGuard::thread();
    // Skip the initial unpin sidecar dir sync, then fail the rollback dir sync.
    rbitcoin_store::io_handle::arm_fail_dir_sync_after(1, 1);
    let err = q.unpin_seqsigwit_height(0).unwrap_err();
    drop(_dir_sync);
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    assert!(q.seqsigwit_pin_contains(0));
    // `write_named_tmp` renames before `fsync_parent_dir`: remove the file so
    // `flush_for_shutdown` only restores `saved` if `seqsigwit_pins_dirty` stayed true.
    std::fs::remove_file(&pins).unwrap();
    q.flush_for_shutdown().unwrap();
    assert_eq!(std::fs::read(&pins).unwrap(), saved);

    // 3. Missing keep file while still pinned is corrupt; unpinning mid-read returns Ok(None).
    let (_dir, q) = temp_query("pin-spill-race");
    let mut hashes = Vec::new();
    connect_range(&q, Fk::NULL, None, 2, b"race-witness", &mut hashes);
    q.set_prune_seqsigwit(true).unwrap();
    let low = q.block_tx_fks(Height(0)).unwrap()[0];
    let tx = q.get_tx(low).unwrap();
    q.publish_seqsigwit_pin(0, hashes[0]).unwrap();
    q.set_pruneheight(Some(Height(0))).unwrap();
    q.clear_seqsigwit_ram_window();
    let path = q.store().path().join("seqsigwit.keep/0.ssw");
    let ins = q
        .seqsigwit_spill_inputs_with_count(low, tx.input_count)
        .unwrap()
        .expect("pinned keep row");
    std::fs::remove_file(&path).unwrap();
    let err = q.seqsigwit_spill_inputs_with_count(low, tx.input_count).unwrap_err();
    assert!(err.to_string().contains("window miss"), "{err}");
    q.persist_seqsigwit_spill_height(Height(0), &[(low, ins.as_slice())])
        .unwrap();
    rbitcoin_query::set_seqsigwit_spill_read_hook_for_test(Some(|q| {
        assert!(q.unpin_seqsigwit_height(0).unwrap());
    }));
    let got = q.seqsigwit_spill_inputs_with_count(low, tx.input_count);
    rbitcoin_query::set_seqsigwit_spill_read_hook_for_test(None);
    assert!(got.unwrap().is_none());
    assert!(!q.seqsigwit_pin_contains(0) && !path.exists());
}

/// [`connect_range`] with no witness, keeping each height's wire block. A
/// height above 0 has its real merkle root, so its block checks out.
/// With `witness`, each coinbase carries it as its witness reserved value
/// and commits to it, so the body is a segwit block.
fn connect_wire_range(q: &Query, n: u32, witness: Option<[u8; 32]>) -> Vec<bitcoin::Block> {
    let mut prev = Fk::NULL;
    let mut parent_hash: Option<[u8; 32]> = None;
    let mut blocks = Vec::new();
    for h in 0..n {
        let (mut header, mut ta) = coinbase_block(h, prev, parent_hash);
        ta.inputs[0].script_sig = fixture_coinbase_script_sig(h);
        if let Some(nonce) = witness {
            ta.inputs[0].witness = vec![nonce.to_vec()];
            ta.outputs
                .push(rbitcoin_store::OutputRecord::unspent(0, witness_commitment_script(&nonce)));
            ta.tx.output_count = 2;
        }
        bind_fixture_txid(&mut ta);
        let ph = parent_hash.unwrap_or([0u8; 32]);
        if h > 0 {
            header.merkle_root = ta.tx.txid;
            header.hash = rbitcoin_store::block_header_hash(
                header.version,
                &ph,
                &header.merkle_root,
                header.timestamp,
                header.bits,
                header.nonce,
            );
        }
        let block = bitcoin::Block {
            header: bitcoin::block::Header {
                version: bitcoin::block::Version::from_consensus(header.version),
                prev_blockhash: bitcoin::BlockHash::from_byte_array(ph),
                merkle_root: bitcoin::TxMerkleNode::from_byte_array(header.merkle_root),
                time: header.timestamp,
                bits: bitcoin::CompactTarget::from_consensus(header.bits),
                nonce: header.nonce,
            },
            txdata: vec![rbitcoin_query::testutil::tx_apply_to_tx(&ta)],
        };
        if h > 0 {
            assert_eq!(block.block_hash().to_byte_array(), header.hash);
        }
        assert!(block.check_witness_commitment());
        parent_hash = Some(header.hash);
        prev = q.connect_block(Height(h), &header, &[ta]).unwrap();
        blocks.push(block);
    }
    blocks
}

/// The commitment output of a coinbase-only block: its witness root is the
/// coinbase's all-zero wtxid.
fn witness_commitment_script(nonce: &[u8; 32]) -> Vec<u8> {
    let root = bitcoin::WitnessMerkleNode::from_byte_array([0u8; 32]);
    let commitment = bitcoin::Block::compute_witness_commitment(&root, nonce);
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend_from_slice(&commitment.to_byte_array());
    script
}

/// `getblockfrompeer` restore: a fetched body for a pruned height is checked
/// against Class A, its scriptSig and witness are written to the keep file,
/// and the height is pinned. A body that does not match writes nothing, and
/// a height in the keep window is not a restore.
#[test]
fn seqsigwit_restore_pins_a_pruned_height_from_a_fetched_body() {
    let (_dir, q) = temp_query("pin-restore");
    let params = rbitcoin_consensus::ChainParams::regtest();
    q.set_prune_seqsigwit(true).unwrap();
    let blocks = connect_wire_range(&q, 3, None);
    q.set_pruneheight(Some(Height(1))).unwrap();
    q.clear_seqsigwit_ram_window();
    let fk = q.block_tx_fks(Height(1)).unwrap()[0];
    let tx = q.get_tx(fk).unwrap();
    let keep = q.store().path().join("seqsigwit.keep/1.ssw");
    assert!(!keep.exists());
    assert!(matches!(
        q.tx_input_at_fk(fk, &tx, 0).unwrap_err(),
        StoreError::Pruned { .. }
    ));

    // A body whose transactions do not match the header's merkle root.
    let mut bad = blocks[1].clone();
    bad.txdata[0].input[0].script_sig = bitcoin::ScriptBuf::from_bytes(vec![0x51]);
    assert!(matches!(
        q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &bad).unwrap_err(),
        StoreError::Rejected(_)
    ));
    // The right body at the wrong height.
    assert!(matches!(
        q.restore_seqsigwit_height(&params, 0, q.seqsigwit_unpin_epoch(0), &blocks[1]).unwrap_err(),
        StoreError::Rejected(_)
    ));
    assert!(!keep.exists(), "a mismatch writes no keep file");
    assert_eq!(q.seqsigwit_pin_count(), 0, "and no pin");

    q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &blocks[1]).unwrap();
    q.clear_seqsigwit_ram_window();
    assert!(keep.is_file());
    assert!(q.seqsigwit_pin_contains(1));
    assert_eq!(
        q.seqsigwit_pin_height_of(&blocks[1].block_hash().to_byte_array()),
        Some(1)
    );
    let ins = q.tx_input_at_fk(fk, &tx, 0).unwrap();
    assert_eq!(ins.script_sig, fixture_coinbase_script_sig(1));
    q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &blocks[1]).unwrap();
    assert_eq!(q.seqsigwit_pin_count(), 1, "a repeat is a no-op");

    assert!(matches!(
        q.restore_seqsigwit_height(&params, 2, q.seqsigwit_unpin_epoch(2), &blocks[2]).unwrap_err(),
        StoreError::Rejected(_)
    ));
    let asked = q.seqsigwit_unpin_epoch(1);
    assert!(q.unpin_seqsigwit_height(1).unwrap());
    assert!(!keep.exists());
    assert!(
        matches!(
            q.restore_seqsigwit_height(&params, 1, asked, &blocks[1]).unwrap_err(),
            StoreError::Rejected("seqsigwit restore: height unpinned since the request")
        ),
        "a restore asked before the unpin does not pin the height again"
    );
    assert!(!keep.exists());
    assert!(!q.seqsigwit_pin_contains(1));
    q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &blocks[1]).unwrap();
    assert!(q.seqsigwit_pin_contains(1), "unpin then restore again");
}

/// A restored segwit body keeps its exact witness bytes. A copy whose
/// witness alone differs fails the commitment and writes nothing. A
/// restored height is not owed to the tip seal, so unpinning it right after
/// does not fail the next seal.
#[test]
fn seqsigwit_restore_keeps_the_witness_and_lets_an_unpin_reach_the_seal() {
    const NONCE: [u8; 32] = [0x5a; 32];
    let (_dir, q) = temp_query("pin-restore-witness");
    let params = rbitcoin_consensus::ChainParams::regtest();
    q.set_prune_seqsigwit(true).unwrap();
    let blocks = connect_wire_range(&q, 3, Some(NONCE));
    q.set_pruneheight(Some(Height(1))).unwrap();
    q.flush_tip(None).unwrap();
    q.clear_seqsigwit_ram_window();
    let fk = q.block_tx_fks(Height(1)).unwrap()[0];
    let tx = q.get_tx(fk).unwrap();
    let keep = q.store().path().join("seqsigwit.keep/1.ssw");

    let mut changed = blocks[1].clone();
    changed.txdata[0].input[0].witness = bitcoin::Witness::from_slice(&[[0x5bu8; 32]]);
    assert_eq!(changed.block_hash(), blocks[1].block_hash());
    assert!(matches!(
        q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &changed).unwrap_err(),
        StoreError::Rejected(_)
    ));
    assert!(!keep.exists(), "a changed witness writes no keep file");
    assert_eq!(q.seqsigwit_pin_count(), 0, "and no pin");

    q.restore_seqsigwit_height(&params, 1, q.seqsigwit_unpin_epoch(1), &blocks[1]).unwrap();
    q.clear_seqsigwit_ram_window();
    let ins = q.tx_input_at_fk(fk, &tx, 0).unwrap();
    assert_eq!(ins.witness, vec![NONCE.to_vec()]);
    assert_eq!(ins.script_sig, fixture_coinbase_script_sig(1));

    assert!(q.unpin_seqsigwit_height(1).unwrap());
    assert!(!keep.exists());
    q.flush_tip(None).unwrap();
}

/// An unpin that names a block removes only that block's pin. When the
/// height is pinned to another block by the time the writer runs it, the
/// pin stays and the answer is `false`. Only an unpin that removes the pin
/// starts a new unpin epoch for the height.
#[test]
fn seqsigwit_unpin_by_hash_leaves_another_blocks_pin() {
    let (_dir, q) = temp_query("pin-unpin-by-hash");
    q.set_prune_seqsigwit(true).unwrap();
    let blocks = connect_wire_range(&q, 3, None);
    let hash = blocks[2].block_hash().to_byte_array();
    q.publish_seqsigwit_pin(2, hash).unwrap();

    assert!(!q.unpin_seqsigwit_pin(2, Some([0x33; 32])).unwrap());
    assert!(q.seqsigwit_pin_contains(2), "another block's pin stays");
    assert!(!q.unpin_seqsigwit_pin(1, None).unwrap());
    assert_eq!(q.seqsigwit_unpin_epoch(2), 0, "an unpin that removes nothing keeps the epoch");
    assert_eq!(q.seqsigwit_unpin_epoch(1), 0);
    assert!(q.unpin_seqsigwit_pin(2, Some(hash)).unwrap());
    assert!(!q.seqsigwit_pin_contains(2));
    assert!(q.seqsigwit_unpin_epoch(2) > 0, "a removal starts a new epoch");
    assert_eq!(q.seqsigwit_unpin_epoch(1), 0, "for its height only");
}

/// Txids, the merkle root and stored outputs do not cover witness bytes. A
/// body for a height with no witness commitment, with witness added to an
/// input, is refused by the same BIP141 rules a connect applies: after
/// segwit for having no commitment, before segwit for having witness at
/// all. Nothing is written or pinned; the untouched body still restores.
#[test]
fn seqsigwit_restore_refuses_witness_a_body_does_not_commit_to() {
    let (_dir, q) = temp_query("pin-restore-injected-witness");
    q.set_prune_seqsigwit(true).unwrap();
    let blocks = connect_wire_range(&q, 3, None);
    q.set_pruneheight(Some(Height(1))).unwrap();
    let keep = q.store().path().join("seqsigwit.keep/1.ssw");
    let mut injected = blocks[1].clone();
    injected.txdata[0].input[0].witness = bitcoin::Witness::from_slice(&[vec![0xee; 520]]);
    assert_eq!(injected.block_hash(), blocks[1].block_hash());

    let segwit = rbitcoin_consensus::ChainParams::regtest();
    let mut pre_segwit = rbitcoin_consensus::ChainParams::regtest();
    pre_segwit.segwit_height_overlay = Some(10);
    for params in [&segwit, &pre_segwit] {
        assert!(matches!(
            q.restore_seqsigwit_height(params, 1, q.seqsigwit_unpin_epoch(1), &injected).unwrap_err(),
            StoreError::Rejected(_)
        ));
    }
    assert!(!keep.exists(), "injected witness writes no keep file");
    assert_eq!(q.seqsigwit_pin_count(), 0, "and no pin");

    q.restore_seqsigwit_height(&pre_segwit, 1, q.seqsigwit_unpin_epoch(1), &blocks[1]).unwrap();
    assert!(q.seqsigwit_pin_contains(1));
}

/// During IBD a restore goes to the confirm-write thread as
/// `ConfirmWriteMsg::Restore`; with no channel it is refused, not applied on
/// the caller.
#[test]
fn seqsigwit_restore_request_uses_the_confirm_write_channel() {
    let (_dir, q) = temp_query("pin-restore-request");
    let params = std::sync::Arc::new(rbitcoin_consensus::ChainParams::regtest());
    q.set_prune_seqsigwit(true).unwrap();
    let blocks = connect_wire_range(&q, 2, None);
    q.set_pruneheight(Some(Height(1))).unwrap();
    let body = std::sync::Arc::new(blocks[1].clone());
    assert!(matches!(
        q.request_seqsigwit_restore(std::sync::Arc::clone(&params), 1, 0, std::sync::Arc::clone(&body))
            .unwrap_err(),
        StoreError::Cancelled("confirm write stopped")
    ));
    assert_eq!(q.seqsigwit_pin_count(), 0);

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    q.attach_confirm_write(tx);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| q.request_seqsigwit_restore(params, 1, 0, body).unwrap());
        let msg = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("restore is a confirm-write item");
        let rbitcoin_query::ConfirmWriteMsg::Restore {
            params,
            height,
            epoch,
            block,
            reply,
        } = msg
        else {
            panic!("restore request arrived as another confirm-write item");
        };
        assert_eq!(height, 1);
        reply
            .send(q.restore_seqsigwit_height(&params, height, epoch, &block))
            .unwrap();
        worker.join().unwrap();
    });
    assert!(q.seqsigwit_pin_contains(1));
    q.detach_confirm_write();
}

/// A compact keep file holds one block's records, so a slot reads the key or
/// script it refers to from the same file. Neither encoding reads the other's
/// file.
#[test]
fn compact_keep_file_reads_references_between_slots() {
    use rbitcoin_store::{ClassAFormat, SeqsigwitCodec};
    let dir = rbitcoin_store::testutil::TempDir::labeled("compact-keep").unwrap();
    let secret = rbitcoin_store::store_secret::StoreSecret::load_or_create(dir.path()).unwrap();
    let codec = SeqsigwitCodec::masked(ClassAFormat::Compact, secret.clone());
    let script = vec![0x51; 200];
    let blocks: Vec<Vec<InputRecord>> = (0..1100u32)
        .map(|i| {
            let mut witness = vec![vec![i as u8; 20], script.clone()];
            if i == 700 {
                witness.push(vec![7; 70_000]);
            }
            vec![InputRecord::unstamped([0; 32], i, vec![], witness)]
        })
        .collect();
    let mut encoder = codec.encoder();
    let payloads: Vec<Vec<u8>> = blocks
        .iter()
        .map(|ins| {
            let mut record = Vec::new();
            encoder.encode(ins, &mut record);
            record
        })
        .collect();
    let hash = [0x44; 32];
    let image = rbitcoin_query::build_image(&hash, &payloads, &codec).unwrap();
    assert!(image.starts_with(b"rbtcssw2"));
    assert!(image.len() < 70_000 + 1100 * 40, "{}", image.len());
    assert_eq!(image[12..16], [1, 0, 0, 0], "one record is 64 KiB or more");
    let path = write_image(dir.path(), "compact.ssw", &image);
    let read = |slots: &[(u64, u32)], codec: &SeqsigwitCodec| {
        rbitcoin_query::read_slots(&path, &hash, 1100, slots, codec)
    };
    for slots in [vec![1099], vec![5, 1023, 1024], (0..1100).collect::<Vec<_>>()] {
        let wants: Vec<(u64, u32)> = slots.iter().map(|&s| (s, 1)).collect();
        let got = read(&wants, &codec).unwrap().unwrap();
        for (slot, ins) in slots.iter().zip(got) {
            assert_eq!(ins, blocks[*slot as usize]);
        }
    }
    let wide = SeqsigwitCodec::masked(ClassAFormat::Wide, secret);
    assert!(read(&[(0, 1)], &wide).is_err());
}
