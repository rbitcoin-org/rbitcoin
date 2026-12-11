use rbitcoin_consensus::{ScriptCheckJob, ScriptVerifyFlags};
use rbitcoin_query::confirm_run::scripts::{
    apply_script, drive_try_start, take_script_jobs, DriveStart, Inflight, ScriptWork,
    SCRIPT_WAVES_MAX,
};
use rbitcoin_query::confirm_run::{LoadedBatch, Prepared, ScriptPreverified};
use rbitcoin_query::{BatchParents, ConfirmStats};
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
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

fn empty_tx() -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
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

/// A job that spends `n_in` `OP_TRUE` outputs, with `OP_0` at `bad`.
fn spend_job(n_in: usize, bad: Option<usize>) -> ScriptCheckJob {
    let prevouts = (0..n_in)
        .map(|i| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![if bad == Some(i) {
                0x00
            } else {
                0x51
            }]),
        })
        .collect();
    let mut tx = empty_tx();
    tx.input = vec![bitcoin::TxIn::default(); n_in];
    ScriptCheckJob::new(
        prevouts,
        tx,
        ScriptVerifyFlags::buried(true, true, true, true, true),
    )
}

/// A transaction with more than four inputs becomes one item per run of
/// four, each with its block's height. The runs cover every input: a bad
/// input fails exactly the item that holds it. `script_jobs` still counts
/// transactions.
#[test]
fn a_large_transaction_is_checked_in_runs_that_cover_every_input() {
    let block = |height, job| Prepared {
        height: rbitcoin_primitives::Height(height),
        header_fk: rbitcoin_primitives::Fk(u64::from(height)),
        tx_fks: Vec::new(),
        jobs: vec![job],
        spends: Vec::new(),
        fees: 0,
        check_scripts: true,
        time: 0,
        bits: bitcoin::CompactTarget::from_consensus(0),
        hash: [0; 32],
        txids: Vec::new(),
        prev_mtp: 0,
    };
    for bad in 0..9 {
        let mut prepared = vec![
            block(7, spend_job(4, None)),
            block(8, spend_job(9, Some(bad))),
        ];
        let stats = ConfirmStats::default();
        let (work, heights) = take_script_jobs(&mut prepared, &ScriptPreverified::new(), &stats);

        assert_eq!(heights, vec![7, 8, 8, 8], "one whole job and three runs");
        assert!(
            matches!(work[0], ScriptWork::Tx(_)),
            "four inputs stay whole"
        );
        assert_eq!(stats.script_jobs.load(Ordering::Relaxed), 2);
        let failed: Vec<bool> = work.iter().map(|w| apply_script(w).is_err()).collect();
        let mut want = vec![false; 4];
        want[1 + bad / 4] = true;
        assert_eq!(failed, want, "bad input {bad}");
    }
}
