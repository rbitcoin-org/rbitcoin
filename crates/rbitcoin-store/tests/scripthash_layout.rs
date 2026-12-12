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
