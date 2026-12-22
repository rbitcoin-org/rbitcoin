rbitcoin_store::skip_flushes_before_main!();

mod confirm_feed_wait;
mod frontier_competing;
mod frontier_replay;
mod ibd;
mod ibd_smoke;
mod peer_header_sync_journey;

/// Mine through [`rbitcoin_net::chain::ChainHub::generate_to_script_for_rpc_async`],
/// the path RPC `generate*` ships. The task runs on a suite runtime and the
/// caller blocks until it returns, so a plain test thread can call it.
pub(crate) trait Mine {
    fn mine(
        &self,
        nblocks: u32,
        script_pubkey: bitcoin::ScriptBuf,
        txs: Vec<bitcoin::Transaction>,
    ) -> Result<Vec<bitcoin::BlockHash>, rbitcoin_net::error::NetError>;
}

impl Mine for std::sync::Arc<rbitcoin_net::chain::ChainHub> {
    fn mine(
        &self,
        nblocks: u32,
        script_pubkey: bitcoin::ScriptBuf,
        txs: Vec<bitcoin::Transaction>,
    ) -> Result<Vec<bitcoin::BlockHash>, rbitcoin_net::error::NetError> {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        let rt = RT.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("mine runtime")
        });
        let hub = std::sync::Arc::clone(self);
        let (tx, rx) = std::sync::mpsc::channel();
        rt.spawn(async move {
            let mined = hub
                .generate_to_script_for_rpc_async(nblocks, script_pubkey, txs, false)
                .await;
            // Release the clone before the caller wakes, so it can unwrap.
            drop(hub);
            let _ = tx.send(mined);
        });
        rx.recv().expect("mine task")
    }
}

fn send_incomplete_batch(query: &rbitcoin_query::Query, hash: bitcoin::BlockHash, epoch: u64) {
    use bitcoin::hashes::Hash;
    use rbitcoin_primitives::{Fk, Height};
    use rbitcoin_query::confirm_run::{Prepared, ScriptOkBatch};

    // One prepared height without its wire block fails wire_headers in the writer.
    let batch = ScriptOkBatch {
        epoch,
        prepared: vec![Prepared {
            height: Height(1),
            header_fk: Fk(1),
            tx_fks: vec![],
            jobs: vec![],
            spends: vec![],
            fees: 0,
            check_scripts: false,
            time: 0,
            bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
            hash: hash.to_byte_array(),
            txids: vec![],
            prev_mtp: 0,
        }],
        wire_bytes: 0,
        wire_blocks: vec![],
        batch_parents: rbitcoin_query::BatchParents::new(),
        archive_plan: None,
        index_seal: Default::default(),
        trust_script_warns: vec![],
        holds: vec![],
    };
    query
        .confirm_write
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .send(rbitcoin_query::ConfirmWriteMsg::Batch(batch))
        .expect("writer attached");
}
