//! Cells inside the scripthash page walk.
//!
//! `history_window_wider_than_eight_weeks_is_refused` and
//! `newest_page_wide_gap_uses_spend_slots` already enter this walk. They do
//! not sit on an empty tail, a newest-first tail, a window of exactly
//! [`MAX_HISTORY_WINDOW`], or a create on each edge.

use rbitcoin_primitives::{Fk, Height};
use rbitcoin_query::scripthash::{HistoryFilter, HistoryOrder, ShJoinNeed, MAX_HISTORY_WINDOW};
use rbitcoin_query::testutil::FixtureChain;
use rbitcoin_query::{ChainView, TxApply};
use rbitcoin_store::{HeaderRecord, InputRecord, OutputRecord, TxRecord};

fn coinbase(h: u32, prev: Fk, parent_hash: Option<[u8; 32]>) -> (HeaderRecord, TxApply) {
    let version = 1;
    let timestamp = h + 1;
    let bits = 0x207fffff;
    let nonce = h;
    let mut merkle = [0u8; 32];
    merkle[0..4].copy_from_slice(&h.to_le_bytes());
    merkle[4] = 0xab;
    let hash = match parent_hash {
        None => merkle,
        Some(ph) => {
            rbitcoin_store::block_header_hash(version, &ph, &merkle, timestamp, bits, nonce)
        }
    };
    let header = HeaderRecord {
        prev_fk: prev,
        version,
        timestamp,
        bits,
        nonce,
        merkle_root: merkle,
        hash,
        size: 0,
        weight: 0,
    };
    let mut txid = [0u8; 32];
    txid[0..4].copy_from_slice(&h.to_le_bytes());
    txid[31] = 0xcb;
    let ta = TxApply {
        tx: TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        inputs: vec![InputRecord {
            prev_txid: [0u8; 32],
            parent: rbitcoin_store::InputParent::Coinbase,
            sequence: u32::MAX,
            script_sig: vec![h as u8],
            witness: vec![],
        }],
        outputs: vec![OutputRecord::unspent(50_0000_0000, vec![0x51])],
    };
    (header, ta)
}

fn chain(
    n: u32,
) -> (
    rbitcoin_query::testutil::TempDir,
    rbitcoin_query::Query,
    Vec<Fk>,
    Vec<[u8; 32]>,
) {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sh-page-walk");
    q.set_spend_index(true);
    let mut prev = Fk::NULL;
    let mut parent = None;
    let mut fks = Vec::new();
    let mut txids = Vec::new();
    for h in 0..n {
        let (header, ta) = coinbase(h, prev, parent);
        txids.push(ta.tx.txid);
        parent = Some(header.hash);
        prev = q.connect_block(Height(h), &header, &[ta]).unwrap();
        fks.push(q.block_tx_fks(Height(h)).unwrap()[0]);
    }
    (dir, q, fks, txids)
}

fn sh() -> [u8; 32] {
    rbitcoin_store::script_hash(&[0x51])
}

/// An empty tail is zero. A newest-first tail is its length, not the
/// height-ascending count under a page edge of zero.
#[test]
fn history_tail_keep_splits_empty_from_order() {
    let (dir, q, fks, _) = chain(2);
    let asc = HistoryFilter::open();
    let mut newest = asc.clone();
    newest.order = HistoryOrder::NewestFirst;
    assert_eq!(q.history_tail_keep(&[], &asc, &[]).unwrap(), 0);
    assert_eq!(q.history_tail_keep(&[], &newest, &[]).unwrap(), 0);
    let rest = [fks[1]];
    assert_eq!(q.history_tail_keep(&[], &newest, &rest).unwrap(), 1);
    assert_eq!(q.history_tail_keep(&[], &asc, &rest).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One row fills a height-ascending page, so later creates stay off the join.
/// The filtered history list would hide that: its limit truncates after the
/// join. `history_window_wider_than_eight_weeks_is_refused` does not limit
/// the page. Spend slots are off, so each create closes the peek group.
#[test]
fn height_asc_page_stops_when_the_first_row_fills_it() {
    let (dir, q, fks, _) = chain(3);
    q.set_spend_index(false);
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let mut filter = HistoryFilter::open();
    filter.limit = Some(1);
    filter.order = HistoryOrder::HeightAsc;
    let (out, _, _) = q
        .join_page_waves(&sh(), &fks, ShJoinNeed::HISTORY, &view, &filter)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].out.create_height, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Cap 0 never skips the join. A cap below the create count does. Deleting
/// either `if` would skip an uncapped script or fill a capped one.
#[test]
fn page_without_full_slot_follows_the_create_cap() {
    let (dir, q, _, _) = chain(3);
    q.apply_sh_pending().unwrap();
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let mut filter = HistoryFilter::open();
    filter.limit = Some(1);
    q.set_max_sh_creates(0);
    assert!(
        !q.page_without_full_slot(&sh(), &filter, &None, &view)
            .unwrap(),
        "cap 0 uses the full join"
    );
    q.set_max_sh_creates(1);
    assert!(
        q.page_without_full_slot(&sh(), &filter, &None, &view)
            .unwrap(),
        "three creates over cap 1 skip the join"
    );
    q.set_max_sh_creates(3);
    assert!(
        !q.page_without_full_slot(&sh(), &filter, &None, &view)
            .unwrap(),
        "a create count equal to the cap still joins"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A cursor on another scripthash still bounds this page to older rows.
/// The same-height create of this script is dropped only when `after_height`
/// is filled. Deleting the inner `if` would keep it.
#[test]
fn newest_page_keeps_older_rows_when_the_cursor_is_absent() {
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sh-after-absent-and");
    q.set_spend_index(true);
    let (h0, ta0) = coinbase(0, Fk::NULL, None);
    let prev = q.connect_block(Height(0), &h0, &[ta0]).unwrap();
    let (h1, _) = coinbase(1, prev, Some(h0.hash));
    let mut cursor = coinbase(1, prev, Some(h0.hash)).1;
    cursor.tx.txid = [0x01; 32];
    cursor.outputs[0] = OutputRecord::unspent(50_0000_0000, vec![0x52]);
    let mut sibling = coinbase(1, prev, Some(h0.hash)).1;
    sibling.tx.txid = [0xff; 32];
    q.connect_block(Height(1), &h1, &[cursor, sibling]).unwrap();
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let mut filter = HistoryFilter::esplora_chain_page(Some([0x01; 32]));
    filter.after_absent_keeps_older = true;
    let got = q
        .scripthash_history_filtered_in(&sh(), &filter, &view)
        .unwrap();
    assert!(got.cursor_missing);
    assert_eq!(
        got.rows.iter().map(|r| r.height).collect::<Vec<_>>(),
        vec![0],
        "strict after_height must drop the same-height create"
    );
}

/// A window of [`MAX_HISTORY_WINDOW`] blocks is served. One more is refused.
/// The wide-window journey sits past that bound.
#[test]
fn history_window_of_exactly_eight_weeks_is_served() {
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sh-page-span");
    let script = [9u8; 32];
    let ok_view = ChainView {
        height: Height(MAX_HISTORY_WINDOW - 1),
        hash: [0; 32],
        header_fk: Fk::NULL,
    };
    let filter = HistoryFilter::height_window(0, None);
    let rows = q.height_window_history(&script, &filter, &ok_view).unwrap();
    assert!(rows.rows.is_empty());
    let wide_view = ChainView {
        height: Height(MAX_HISTORY_WINDOW),
        hash: [0; 32],
        header_fk: Fk::NULL,
    };
    let err = q
        .height_window_history(&script, &filter, &wide_view)
        .unwrap_err();
    assert!(
        matches!(
            err,
            rbitcoin_store::StoreError::Rejected("history window too wide")
        ),
        "{err}"
    );
}

/// Heights on `from` and on `high` stay. The height under `from` does not.
#[test]
fn history_window_keeps_both_edges() {
    let (dir, q, _, _) = chain(3);
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let filter = HistoryFilter::height_window(1, Some(3));
    let rows = q.height_window_history(&sh(), &filter, &view).unwrap();
    let heights: Vec<i64> = rows.rows.iter().map(|row| row.height).collect();
    assert_eq!(heights, vec![1, 2]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A cursor at the pinned height is the next page. A cursor above the pin,
/// or on the exclusive `to_height`, is absent.
#[test]
fn newest_page_scan_splits_the_pin_from_the_upper_bound() {
    let (dir, q, _, txids) = chain(2);
    let mut view = q.pin_sh_chain_view().unwrap().expect("view");
    view.height = Height(0);
    let mut at_pin = HistoryFilter::esplora_chain_page(Some(txids[0]));
    let scan = q.newest_page_scan(&at_pin, &view).unwrap().expect("at pin");
    assert!(scan.strict);
    assert_eq!(scan.high, 0);
    let above = HistoryFilter::esplora_chain_page(Some(txids[1]));
    assert!(q.newest_page_scan(&above, &view).unwrap().is_none());
    view.height = Height(1);
    at_pin.to_height = Some(1);
    at_pin.after_txid = Some(txids[1]);
    assert!(q.newest_page_scan(&at_pin, &view).unwrap().is_none());
    at_pin.to_height = Some(2);
    let scan = q
        .newest_page_scan(&at_pin, &view)
        .unwrap()
        .expect("below to");
    assert_eq!(scan.high, 1);
    at_pin.to_height = Some(0);
    assert!(q.newest_page_scan(&at_pin, &view).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Strict mode does not count the cursor height. Open mode does.
#[test]
fn newest_create_window_counts_the_high_only_when_open() {
    let (dir, q, fks, _) = chain(2);
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let strict = q.newest_create_window(&fks, 1, 1, true, &view).unwrap();
    assert_eq!(strict.bound, Some(0));
    let open = q.newest_create_window(&fks, 1, 1, false, &view).unwrap();
    assert_eq!(open.bound, Some(1));
    let dropped = q.newest_create_window(&fks, 1, 0, true, &view).unwrap();
    let heights: Vec<u32> = dropped.creates.iter().map(|(h, _)| *h).collect();
    assert_eq!(heights, vec![0], "a create above high is not a candidate");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Three spent outputs of one script stay one peek group, so a full page
/// does not stop between them. Closing on a group that still accepts would
/// drop the later spends.
#[test]
fn height_asc_page_keeps_a_spend_group_that_still_accepts() {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("sh-spend-page");
    q.set_spend_index(true);
    let (h0, ta0) = coinbase(0, Fk::NULL, None);
    let mut prev = q
        .connect_block(Height(0), &h0, std::slice::from_ref(&ta0))
        .unwrap();
    let mut parent_hash = h0.hash;
    let mut prev_tx = ta0;
    let mut prev_fk = q.block_tx_fks(Height(0)).unwrap()[0];
    let mut fks = vec![prev_fk];
    for h in 1..3u32 {
        let (header, cb) = coinbase(h, prev, Some(parent_hash));
        let mut cb = cb;
        cb.outputs = vec![OutputRecord::unspent(50_0000_0000, vec![0x52])];
        let mut spend = cb.clone();
        spend.tx.txid[31] = 0x5e;
        spend.outputs = vec![OutputRecord::unspent(1, vec![0x51])];
        spend.inputs = vec![InputRecord {
            prev_txid: prev_tx.tx.txid,
            parent: rbitcoin_store::InputParent::Prevout {
                create_fk: prev_fk,
                vout: 0,
            },
            sequence: u32::MAX,
            script_sig: vec![],
            witness: vec![],
        }];
        prev = q
            .connect_block(Height(h), &header, &[cb, spend.clone()])
            .unwrap();
        parent_hash = header.hash;
        let block_fks = q.block_tx_fks(Height(h)).unwrap();
        prev_fk = block_fks[1];
        fks.push(prev_fk);
        prev_tx = spend;
    }
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let mut filter = HistoryFilter::open();
    filter.limit = Some(1);
    filter.order = HistoryOrder::HeightAsc;
    let (out, _, _) = q
        .join_page_waves(&sh(), &fks, ShJoinNeed::HISTORY, &view, &filter)
        .unwrap();
    assert_eq!(out.len(), 3, "an open spend group is one page wave");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Both caps at zero skip the create-count admit. A positive cap with the
/// heavy gate off still refuses a list past the cap.
#[test]
fn unpaged_history_refuses_past_the_cap_when_heavy_is_off() {
    let (dir, q, _, _) = chain(3);
    q.set_max_sh_creates(0);
    q.set_heavy_sh_creates(0);
    assert!(q.scripthash_history(&sh()).unwrap().len() >= 3);
    q.set_max_sh_creates(1);
    let err = q.scripthash_history(&sh()).unwrap_err();
    assert!(
        matches!(err, rbitcoin_store::StoreError::ShCreatesCap { .. }),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `to_height` 0 is an empty newest page. A list as long as the limit, under
/// a lower create cap, is still served: the cap applies only past the limit.
#[test]
fn newest_summary_empty_at_zero_and_served_when_the_list_matches_the_limit() {
    let (dir, q, _, _) = chain(2);
    let view = q.pin_sh_chain_view().unwrap().expect("view");
    let mut filter = HistoryFilter::open();
    filter.limit = Some(2);
    filter.order = HistoryOrder::NewestFirst;
    filter.to_height = Some(0);
    let empty = q
        .scripthash_history_summary_filtered_in(&sh(), &filter, &view)
        .unwrap();
    assert!(empty.rows.is_empty());
    filter.to_height = None;
    q.set_max_sh_creates(1);
    let rows = q
        .scripthash_history_summary_filtered_in(&sh(), &filter, &view)
        .unwrap();
    assert_eq!(rows.rows.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}
