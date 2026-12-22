use std::sync::Arc;

use rbitcoin_primitives::{Fk, Height};
use rbitcoin_store::SPEND_DURABLE_INTERVAL_MS;

use rbitcoin_query::connect::{tx_fks_are_contiguous, TipFlush};
use rbitcoin_query::spend_sync::{
    after_checkpoint, checkpoint_due, checkpoint_wait_ms, park_while_running, AfterCheckpoint,
    CheckpointFailAction, CheckpointFailLog, SpendSync, SPEND_FAIL_BACKOFF_MS,
};

#[test]
fn checkpoint_failure_warns_first_then_once_a_minute() {
    let mut log = CheckpointFailLog::default();
    assert_eq!(log.on_failure(0), CheckpointFailAction::First);
    assert_eq!(log.on_failure(1_000), CheckpointFailAction::Quiet);
    assert_eq!(log.on_failure(59_999), CheckpointFailAction::Quiet);
    assert_eq!(log.on_failure(60_000), CheckpointFailAction::Again);
    assert_eq!(log.on_success(), Some(4));
    assert_eq!(log.on_failure(61_000), CheckpointFailAction::First);
    assert_eq!(log.on_success(), Some(1));
    assert_eq!(log.on_success(), None);
}

#[test]
fn shutdown_publishes_the_snapshot() {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("spend-sync-stop");
    let pairs: Vec<_> = (0..=4u32).map(|h| (Height(h), Fk(1))).collect();
    q.store()
        .confirmed
        .set_many(&rbitcoin_store::ClassCWrite::new(), &pairs)
        .unwrap();
    q.store().note_spend_snapshot(4);
    let q = Arc::new(q);
    let sync = SpendSync::spawn(Arc::clone(&q));
    sync.shutdown();
    let raw = std::fs::read(q.store().path().join(rbitcoin_store::SPEND_DURABLE_NAME)).unwrap();
    assert_eq!(u32::from_le_bytes(raw[8..12].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw[12..16].try_into().unwrap()), 4);
    let _ = dir;
}

/// `shutdown_publishes_the_snapshot` reaches this thread. It does not sit on
/// an elapsed interval, a fresh timer, or a stop flag during the failure park.
#[test]
fn checkpoint_schedule_splits_early_elapsed_and_stop() {
    let interval = SPEND_DURABLE_INTERVAL_MS;
    assert_eq!(checkpoint_wait_ms(0, true), None);
    assert_eq!(checkpoint_wait_ms(0, false), Some(interval));
    assert_eq!(checkpoint_wait_ms(interval - 1, false), Some(1));
    assert_eq!(checkpoint_wait_ms(interval, false), None);

    assert!(checkpoint_due(0, true));
    assert!(!checkpoint_due(0, false));
    assert!(!checkpoint_due(interval - 1, false));
    assert!(checkpoint_due(interval, false));

    assert_eq!(after_checkpoint(true, true, true), AfterCheckpoint::Reset);
    assert_eq!(after_checkpoint(false, true, false), AfterCheckpoint::Stop);
    assert_eq!(
        after_checkpoint(false, false, true),
        AfterCheckpoint::Park(SPEND_FAIL_BACKOFF_MS)
    );
    assert_eq!(
        after_checkpoint(false, false, false),
        AfterCheckpoint::Park(interval)
    );
    assert!(park_while_running(false));
    assert!(!park_while_running(true));
}

/// Idle takes the commit. A failed IBD tip flush does not.
/// `shutdown_publishes_the_snapshot` does not hold this lock.
#[test]
fn try_lock_tip_commit_refuses_a_failed_flush() {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("tip-lock-cells");
    assert!(q.try_lock_tip_commit().is_some());
    *q.tip_flush.lock().unwrap() = TipFlush::Failed;
    assert!(q.try_lock_tip_commit().is_none());
    let _ = dir;
}

/// `query_prune_journey` applies the tip watermark. It does not sit on
/// `keep - 1`, on `keep`, or on a second step that must not lower the floor.
#[test]
fn prune_watermark_starts_at_keep_and_does_not_go_backwards() {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("prune-watermark-cells");
    let keep = q.seqsigwit_keep_heights();
    q.prune_seqsigwit_below(Some(Height(keep))).unwrap();
    assert_eq!(q.pruneheight(), None);
    q.set_prune_seqsigwit(true).unwrap();
    q.prune_seqsigwit_below(None).unwrap();
    assert_eq!(q.pruneheight(), None);
    q.prune_seqsigwit_below(Some(Height(keep - 1))).unwrap();
    assert_eq!(q.pruneheight(), None);
    q.prune_seqsigwit_below(Some(Height(keep))).unwrap();
    assert_eq!(q.pruneheight(), Some(Height(0)));
    q.prune_seqsigwit_below(Some(Height(keep + 1))).unwrap();
    assert_eq!(q.pruneheight(), Some(Height(1)));
    q.set_pruneheight(Some(Height(6))).unwrap();
    q.prune_seqsigwit_below(Some(Height(6 + keep - 1))).unwrap();
    assert_eq!(q.pruneheight(), Some(Height(6)));
    let _ = dir;
}

/// `confirm_blocks_run_with_create_pins` writes one strong range when the
/// create keys are adjacent. A gap is not that range.
#[test]
fn adjacent_create_fks_are_one_strong_range() {
    assert!(tx_fks_are_contiguous(&[]));
    assert!(tx_fks_are_contiguous(&[Fk(1)]));
    assert!(tx_fks_are_contiguous(&[Fk(1), Fk(2), Fk(3)]));
    assert!(!tx_fks_are_contiguous(&[Fk(1), Fk(3)]));
    assert!(!tx_fks_are_contiguous(&[Fk(u64::MAX), Fk(0)]));
}
