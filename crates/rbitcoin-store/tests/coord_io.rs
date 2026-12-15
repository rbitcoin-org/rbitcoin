use rbitcoin_store::{coord_shared_lock_held, CoordSharedLock};

/// Neighborhood of the debug coordinator lock flag.
#[test]
fn coord_shared_lock_held_tracks_enter() {
    assert!(!coord_shared_lock_held());
    {
        let _g = CoordSharedLock::enter();
        #[cfg(debug_assertions)]
        assert!(coord_shared_lock_held());
        #[cfg(not(debug_assertions))]
        assert!(!coord_shared_lock_held());
    }
    assert!(!coord_shared_lock_held());
}

/// One body read is at most 64 MiB. Adding a factor is not that cap.
#[test]
fn body_read_max_is_sixty_four_mib() {
    assert_eq!(
        rbitcoin_store::var_table::VarTable::BODY_READ_MAX,
        67_108_864
    );
}
