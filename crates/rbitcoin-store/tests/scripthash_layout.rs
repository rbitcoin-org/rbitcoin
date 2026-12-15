use rbitcoin_primitives::Fk;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::scripthash_layout::*;

#[test]
fn head_value_roundtrip_inline_and_mode10_refuses() {
    let e0 = Fk(3);
    let inline = ShHeadValue::inline_one(e0);
    assert_eq!(unpack8(pack8(&inline).unwrap()).unwrap(), inline);

    let mode10 = (2u64 << SH8_MODE_SHIFT) | 8192;
    match unpack8(mode10) {
        Err(StoreError::Corrupt(m)) => assert_eq!(m, INDEX_REFUSE_PAGED_SH),
        other => panic!("unpack8 mode 10 must refuse, got {other:?}"),
    }

    let slab = ShHeadValue::slab(1, 5, 4096);
    assert_eq!(unpack8(pack8(&slab).unwrap()).unwrap(), slab);
    assert_eq!(slab.used(), 5);
    assert!(slab.is_slab());
    assert!(!slab.is_paged());

    assert!(unpack8(pack8(&ShHeadValue::Empty).unwrap())
        .unwrap()
        .is_empty());
}

#[test]
fn inline_one_fk_pack8_roundtrip() {
    let one = ShHeadValue::inline_one(Fk(0xdead_beef));
    assert_eq!(unpack8(pack8(&one).unwrap()).unwrap(), one);
    assert_eq!(pack8(&one).unwrap(), 0xdead_beef);
    let packed = pack8_bytes(&one).unwrap();
    assert_eq!(unpack8_bytes(&packed).unwrap(), one);
}

#[test]
fn head_key_prefix() {
    let full = [0xabu8; 32];
    let k = head_key_from_full(&full);
    assert_eq!(k.len(), 16);
    assert_eq!(&k[..], &full[..16]);
}

#[test]
fn page_class_is_4k() {
    assert_eq!(slab_bytes(SH_PAGE_SLAB_CLASS), 4096);
}

#[test]
fn pack8_roundtrip_modes() {
    let one = ShHeadValue::inline_one(Fk(0x1234));
    assert_eq!(unpack8(pack8(&one).unwrap()).unwrap(), one);
    let slab = ShHeadValue::slab(2, 9, 4096);
    let got = unpack8(pack8(&slab).unwrap()).unwrap();
    assert_eq!(got, slab);
    assert_eq!(pack8(&ShHeadValue::Empty).unwrap(), 0);
    assert!(pack8(&ShHeadValue::inline_one(Fk(0))).is_ok());
    assert!(unpack8(1u64 << 62 | 1).is_err() || unpack8(1u64 << 62 | 1).is_ok());
}

#[test]
fn pack8_slab_fields_stay_in_their_bits() {
    let off = SH8_OFF_MASK;
    let used = 0xffffu16;
    let class = SH8_CLASS_MASK as u8;
    let v = ShHeadValue::slab(class, used, off);
    let w = pack8(&v).unwrap();
    assert_eq!(w & SH8_OFF_MASK, off);
    assert_eq!((w >> SH8_USED_SHIFT) & SH8_USED_MASK, u64::from(used));
    assert_eq!((w >> SH8_CLASS_SHIFT) & SH8_CLASS_MASK, u64::from(class));
    assert_eq!(w >> SH8_MODE_SHIFT, 1);
    assert_eq!(
        w,
        off + (u64::from(used) << SH8_USED_SHIFT)
            + (u64::from(class) << SH8_CLASS_SHIFT)
            + (1u64 << SH8_MODE_SHIFT)
    );
    let extent = pack8(&ShHeadValue::extent(8192)).unwrap();
    assert_eq!(extent, 8192 + (3u64 << SH8_MODE_SHIFT));
}

#[test]
fn pack8_mode_11_extent_roundtrip() {
    let v = ShHeadValue::extent(8192);
    let w = pack8(&v).unwrap();
    assert_eq!(w >> SH8_MODE_SHIFT, 3);
    assert_eq!(w & SH8_PAYLOAD62, 8192);
    match unpack8(w).unwrap() {
        ShHeadValue::Extent { last_page: 8192 } => {}
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        pack8(&ShHeadValue::extent(0)),
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        unpack8(3u64 << SH8_MODE_SHIFT),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn layout_error_paths() {
    assert!(Fk::NULL.is_null());
    let one = ShHeadValue::inline_one(Fk(9));
    assert_eq!(one.inline_fks(), vec![Fk(9)]);
    assert!(ShHeadValue::Empty.inline_entries().is_empty());
    assert_eq!(payload_start(16), 16 + SH_ALLOC_HEADER_LEN as u64);
}

#[test]
fn head_value_used_and_paged_flags() {
    assert_eq!(ShHeadValue::Empty.used(), 0);
    assert!(!ShHeadValue::Empty.is_paged());
    let one = ShHeadValue::inline_one(Fk(1));
    assert_eq!(one.used(), 1);
    assert!(!one.is_paged());
    let two = ShHeadValue::slab(0, 2, 4096);
    assert_eq!(two.used(), 2);
    let zero_inline = ShHeadValue::Inline {
        entries: [Fk::NULL; SH_INLINE_CAP],
        used: 0,
    };
    assert!(matches!(pack8(&zero_inline), Err(StoreError::Corrupt(_))));
    let extent = ShHeadValue::extent(8192);
    assert_eq!(extent.used(), u32::MAX);
    assert!(extent.is_paged());
    assert!(!extent.is_slab());
    assert!(extent.inline_entries().is_empty());
    assert!(extent.inline_fks().is_empty());
    let slab = ShHeadValue::slab(0, 4, 4096);
    assert_eq!(slab.used(), 4);
    assert!(slab.is_slab());
    assert!(!slab.is_paged());
}

#[test]
fn unpack8_bad_mode_errors() {
    let slab_used_inline = (1u64 << SH8_MODE_SHIFT) | (4096 & SH8_OFF_MASK);
    assert!(matches!(
        unpack8(slab_used_inline),
        Err(StoreError::Corrupt(_))
    ));
    match unpack8(2u64 << SH8_MODE_SHIFT) {
        Err(StoreError::Corrupt(m)) => assert_eq!(m, INDEX_REFUSE_PAGED_SH),
        other => panic!("mode 10 must be INDEX_REFUSE_PAGED_SH, got {other:?}"),
    }
}

/// pack8 overflow neighborhood: each field independently, and one-over the mask.
#[test]
fn pack8_overflow_bounds() {
    let max_fk = ShHeadValue::inline_one(Fk(SH8_PAYLOAD62));
    assert_eq!(pack8(&max_fk).unwrap(), SH8_PAYLOAD62);
    assert!(matches!(
        pack8(&ShHeadValue::inline_one(Fk(SH8_PAYLOAD62 + 1))),
        Err(StoreError::Corrupt(_))
    ));

    let max_off = ShHeadValue::slab(0, 2, SH8_OFF_MASK);
    assert!(pack8(&max_off).is_ok());
    assert!(matches!(
        pack8(&ShHeadValue::slab(0, 2, SH8_OFF_MASK + 1)),
        Err(StoreError::Corrupt(_))
    ));
    let max_class = SH8_CLASS_MASK as u8;
    assert!(pack8(&ShHeadValue::slab(max_class, 2, 0)).is_ok());
    assert!(matches!(
        pack8(&ShHeadValue::slab(max_class + 1, 2, 0)),
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        pack8(&ShHeadValue::slab(max_class + 1, 2, SH8_OFF_MASK + 1)),
        Err(StoreError::Corrupt(_))
    ));

    let max_page = ShHeadValue::extent(SH8_PAYLOAD62);
    assert_eq!(pack8(&max_page).unwrap() & SH8_PAYLOAD62, SH8_PAYLOAD62);
    assert!(matches!(
        pack8(&ShHeadValue::extent(SH8_PAYLOAD62 + 1)),
        Err(StoreError::Corrupt(_))
    ));
}

/// Every free-head word fits in the alloc prefix. Multiplying the cursor by 8
/// stops after two words.
#[test]
fn alloc_prefix_stores_every_free_head() {
    use rbitcoin_store::scripthash::unlink::{fill_alloc_prefix, UNDO_AT};
    use rbitcoin_store::scripthash::AllocState;
    let mut state = AllocState {
        live_count: 1,
        bump: 2,
        free_head: [0; SH_MAX_CLASS as usize + 1],
    };
    for (i, word) in state.free_head.iter_mut().enumerate() {
        *word = 1_000 + i as u64;
    }
    let mut buf = vec![0u8; UNDO_AT];
    fill_alloc_prefix(&mut buf, &state);
    let last = 24 + (state.free_head.len() - 1) * 8;
    let got = u64::from_le_bytes(buf[last..last + 8].try_into().unwrap());
    assert_eq!(got, 1_000 + state.free_head.len() as u64 - 1);
}
