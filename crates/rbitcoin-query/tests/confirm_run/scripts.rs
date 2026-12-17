use rbitcoin_consensus::script_pool::{
    fg_has_unclaimed, start_for_each_owned_chunk, start_for_each_owned_held, DELAY_CLAIM,
    DELAY_CLAIM_CV, DELAY_CLAIM_ENTERED, DELAY_CLAIM_GO, DELAY_CLAIM_MU,
};
use rbitcoin_consensus::{
    genesis_block, ChainParams, ConsensusError, ScriptCheckJob, ScriptVerifyFlags,
};
use rbitcoin_query::confirm_run::index::{apply_index_job, BlockWork, IndexJob};
use rbitcoin_query::confirm_run::scripts::{
    apply_script, drive_try_start, DriveStart, Inflight, SCRIPT_WAVES_MAX,
};
use rbitcoin_query::confirm_run::{LoadedBatch, ScriptPreverified};
use rbitcoin_query::{BatchParents, ConfirmStats, ParentPinView};
use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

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

fn ok_u32(_: &u32) -> Result<(), ConsensusError> {
    Ok(())
}

fn empty_tx() -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
    }
}

fn held_script_wave() -> rbitcoin_consensus::script_pool::OwnedWave<ScriptCheckJob> {
    let job = || ScriptCheckJob::new(Vec::new(), empty_tx(), ScriptVerifyFlags::unconfirmed(0));
    start_for_each_owned_held(vec![job(), job()], apply_script, false)
        .expect("held script")
        .expect("wave")
}

fn held_index_wave() -> rbitcoin_consensus::script_pool::OwnedWave<IndexJob> {
    let block = genesis_block(&ChainParams::regtest());
    let work = Arc::new(BlockWork {
        block: Arc::new(block),
        hash: [0; 32],
        txids: Vec::new(),
        parents: Arc::new(ParentPinView::default()),
        spends_by_tx: Arc::from([]),
        same_block: OnceLock::new(),
        prevouts: Arc::from([]),
        tweaks: Arc::from([]),
        filter: None,
        started: Arc::new(OnceLock::new()),
    });
    start_for_each_owned_held(
        vec![IndexJob::Filter(Arc::clone(&work)), IndexJob::Filter(work)],
        apply_index_job,
        false,
    )
    .expect("held index")
    .expect("wave")
}

/// Stall the first steal claim so later chunks stay unclaimed.
fn with_unclaimed_foreground(body: impl FnOnce()) {
    let _gate = rbitcoin_consensus::script_pool::steal_test_gate();
    DELAY_CLAIM_ENTERED.store(0, Ordering::SeqCst);
    DELAY_CLAIM_GO.store(false, Ordering::SeqCst);
    DELAY_CLAIM.store(true, Ordering::SeqCst);
    let wave = start_for_each_owned_chunk((0..64u32).collect(), ok_u32, 1)
        .expect("publish")
        .expect("wave");
    let result = catch_unwind(AssertUnwindSafe(|| {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !fg_has_unclaimed() {
            assert!(
                Instant::now() < deadline,
                "foreground chunk was not left unclaimed"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        body();
    }));
    {
        let _g = DELAY_CLAIM_MU.lock().unwrap_or_else(|p| p.into_inner());
        DELAY_CLAIM_GO.store(true, Ordering::SeqCst);
        DELAY_CLAIM.store(false, Ordering::SeqCst);
        DELAY_CLAIM_CV.notify_all();
    }
    drop(wave);
    if let Err(payload) = result {
        resume_unwind(payload);
    }
}

#[test]
fn drive_try_start_idles_on_either_gate() {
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

    with_unclaimed_foreground(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send((empty_batch(), 0)).unwrap();
        let mut inflight = VecDeque::new();
        assert!(matches!(
            drive_try_start(&mut inflight, &rx, &mut on_take, &mut on_err),
            DriveStart::Idle
        ));
        assert!(
            rx.try_recv().is_ok(),
            "an unclaimed foreground chunk must not take the batch"
        );
    });
}

#[test]
fn inflight_is_complete_requires_both_waves() {
    let empty = Inflight::start(empty_batch(), 0).expect("empty start");
    assert!(empty.is_complete(), "no jobs is complete");
    let _ = empty.finish();

    let mut scripts_open = Inflight::start(empty_batch(), 0).expect("empty start");
    scripts_open.script_wave = Some(held_script_wave());
    assert!(
        !scripts_open.is_complete(),
        "an open script wave keeps the batch open"
    );
    scripts_open.script_wave = None;

    let mut index_open = Inflight::start(empty_batch(), 0).expect("empty start");
    index_open.index_wave = Some(held_index_wave());
    assert!(
        !index_open.is_complete(),
        "an open index wave keeps the batch open"
    );
    index_open.index_wave = None;
}
