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
