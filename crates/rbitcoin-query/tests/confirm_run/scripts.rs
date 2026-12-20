use rbitcoin_query::confirm_run::scripts::{
    drive_try_start, DriveStart, Inflight, SCRIPT_WAVES_MAX,
};
use rbitcoin_query::confirm_run::{LoadedBatch, ScriptPreverified};
use rbitcoin_query::{BatchParents, ConfirmStats};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

fn empty_batch() -> LoadedBatch {
    LoadedBatch {
        epoch: 0,
        prepared: Vec::new(),
        wire_blocks: Vec::new(),
        batch_parents: BatchParents::new(),
        script_preverified: ScriptPreverified::new(),
        archive_plan: None,
        index_want: rbitcoin_query::confirm_run::index::IndexWant::default(),
        stats: Arc::new(ConfirmStats::default()),
        trust_peer: false,
        trust_warns: Vec::new(),
        wire_bytes: 0,
        holds: Vec::new(),
    }
}

#[test]
fn drive_try_start_idles_when_queue_full() {
    let mut on_take = |_b: &LoadedBatch, _d: Duration| {};
    let mut on_err = |_e, _m, _d: &[_]| true;

    let (tx, rx) = std::sync::mpsc::channel();
    let mut inflight = VecDeque::new();
    for _ in 0..SCRIPT_WAVES_MAX {
        inflight.push_back(Inflight::start(empty_batch(), 0).expect("empty start"));
    }
    tx.send((empty_batch(), 0)).unwrap();
    assert!(matches!(
        drive_try_start(&mut inflight, &rx, &mut on_take, &mut on_err),
        DriveStart::Idle
    ));
    assert!(
        rx.try_recv().is_ok(),
        "a full queue must not take the batch"
    );
    for inf in inflight {
        let _ = inf.finish();
    }
}
