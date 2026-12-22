use super::{
    ctx_empty, ctx_from_mature_pad, ctx_regtest_hub, ctx_shared, dispatch,
    generated_coinbase_value, mature_coinbase_spend, rest_text, spend_generated_coinbase,
};
use axum::http::StatusCode;
use bitcoin::consensus::deserialize;
use bitcoin::{block::Header as BlockHeader, Amount, Block, ScriptBuf, TxOut};
use rbitcoin_primitives::Height;
use rbitcoin_query::chain_view::after_next_height_of_hash_hit;
use rbitcoin_rpc::blockstats::before_next_blockstats_compute;
use rbitcoin_rpc::methods::chain::{
    after_next_gettxout_fk_lookup, before_next_getblock_finish, before_next_utxo_batch_continue,
};
use rbitcoin_rpc::methods::rest::{
    before_next_rest_header_continue, before_next_rest_headers_encode, dispatch_rest,
    serialize_rest_filter, MEMPOOL_HEIGHT,
};
use rbitcoin_rpc::methods::{parse_hash32_display, RpcContext, ERR_INTERNAL, ERR_MISC};
use rbitcoin_store::TxStatRow;
use serde_json::json;

/// Mine one regtest block paying to `descriptor`, then return its display hash.
fn mine_one(ctx: &RpcContext, descriptor: &str) -> String {
    dispatch(
        ctx,
        "generatetodescriptor",
        vec![json!(1), json!(descriptor)],
    )
    .unwrap()[0]
        .as_str()
        .unwrap()
        .to_string()
}

/// Replace `old_tip` at its height with a competing block paying to `descriptor`.
fn replace_tip(ctx: &RpcContext, old_tip: &str, descriptor: &str) -> String {
    dispatch(ctx, "invalidateblock", vec![json!(old_tip)]).unwrap();
    mine_one(ctx, descriptor)
}

#[test]
fn rest_blockfilter_does_not_stamp_replacement_filter_on_reorg_and_stays_watermark_only() {
    let (ctx, dir, _hub) = ctx_regtest_hub();
    ctx.query.set_block_filter_index(true).unwrap();
    rbitcoin_query::prepare_live_indexes(&ctx.query).unwrap();

    let mut active_a = mine_one(&ctx, "raw(51)");
    let filter_a_json = dispatch(&ctx, "getblockfilter", vec![json!(active_a)]).unwrap();
    let filter_a_hex = filter_a_json["filter"].as_str().unwrap().to_string();
    let filter_a_bytes = rbitcoin_primitives::hex_decode(&filter_a_hex).unwrap();
    let hash_a_bytes = parse_hash32_display(&active_a).unwrap();

    // Stable chain serves A in all three formats.
    let (st, body) = rest_text(
        &ctx,
        &format!("/rest/blockfilter/basic/{active_a}.json"),
        "",
    );
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["filter"],
        json!(filter_a_hex)
    );
    let bin = dispatch_rest(
        &ctx,
        &format!("/rest/blockfilter/basic/{active_a}.bin"),
        "",
        &[],
    );
    assert_eq!(bin.status, StatusCode::OK);
    assert_eq!(
        bin.body,
        serialize_rest_filter(&hash_a_bytes, &filter_a_bytes)
    );
    let (st, hex) = rest_text(&ctx, &format!("/rest/blockfilter/basic/{active_a}.hex"), "");
    assert_eq!(st, StatusCode::OK, "{hex}");
    assert_eq!(hex.trim(), rbitcoin_primitives::hex_encode(&bin.body));

    // Mid-call reorg replacing A with B (and sealing B's filter at the same height)
    // must never serve B's filter or stamp A's hash onto B's filter.
    let mut last_stale = String::new();
    for (idx, ext) in ["json", "bin", "hex"].into_iter().enumerate() {
        let replace_desc = format!("raw({})", 52 + idx);
        let target = active_a.clone();
        let ctx_reorg = ctx_shared(&ctx);
        after_next_height_of_hash_hit(move |_| {
            let _ = replace_tip(&ctx_reorg, &target, &replace_desc);
        });
        let reply = dispatch_rest(
            &ctx,
            &format!("/rest/blockfilter/basic/{active_a}.{ext}"),
            "",
            &[],
        );
        let text = String::from_utf8_lossy(&reply.body);
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "rest::blockfilter .{ext} must reject moved block, not serve replacement: {text}"
        );
        assert!(
            text.contains("not found"),
            "rest::blockfilter .{ext} must report not found: {text}"
        );
        last_stale = active_a;
        active_a = dispatch(&ctx, "getbestblockhash", vec![])
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
    }

    // Stale block with archived body: RPC getblockfilter rebuilds it, but REST stays
    // watermark-only and refuses without rebuilding stale branches.
    assert!(dispatch(&ctx, "getblockfilter", vec![json!(last_stale)]).is_ok());
    let (st, body) = rest_text(
        &ctx,
        &format!("/rest/blockfilter/basic/{last_stale}.json"),
        "",
    );
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert!(body.contains("not found"), "{body}");

    // Active block past the watermark still returns "still in the process of being indexed".
    let unsealed = mine_one(&ctx, "raw(55)");
    ctx.query
        .block_filter_table()
        .unwrap()
        .truncate_through(Some(rbitcoin_primitives::Height(1)))
        .unwrap();
    let (st, body) = rest_text(
        &ctx,
        &format!("/rest/blockfilter/basic/{unsealed}.json"),
        "",
    );
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body.contains("still in the process of being indexed"),
        "{body}"
    );

    // Mid-call reorg on an unsealed height reports not found, not still-indexing.
    let target = unsealed.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(56)");
        ctx_reorg
            .query
            .block_filter_table()
            .unwrap()
            .truncate_through(Some(rbitcoin_primitives::Height(1)))
            .unwrap();
    });
    let (st, body) = rest_text(
        &ctx,
        &format!("/rest/blockfilter/basic/{unsealed}.json"),
        "",
    );
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body.contains(&format!("{unsealed} not found")),
        "moved unsealed block must report not found, not still-indexing: {body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn getblockheader_mid_reorg_answers_for_requested_hash_and_uses_active_finish() {
    let (ctx, dir, _hub) = ctx_regtest_hub();

    // Verbose getblockheader across a reorg right after height_of_hash.
    let hash_a = mine_one(&ctx, "raw(51)");
    let before_a = dispatch(&ctx, "getblockheader", vec![json!(hash_a), json!(true)]).unwrap();
    let target = hash_a.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(52)");
    });
    let after_a = dispatch(&ctx, "getblockheader", vec![json!(hash_a), json!(true)]).unwrap();
    assert_eq!(after_a["hash"], json!(hash_a), "{after_a}");
    assert_eq!(after_a["confirmations"], json!(-1), "{after_a}");
    assert_eq!(after_a["merkleroot"], before_a["merkleroot"], "{after_a}");
    assert_eq!(
        after_a["previousblockhash"], before_a["previousblockhash"],
        "{after_a}"
    );
    assert_eq!(after_a["nTx"], before_a["nTx"], "{after_a}");
    assert!(after_a.get("nextblockhash").is_none(), "{after_a}");

    // Non-verbose getblockheader across a reorg right after height_of_hash.
    let hash_a2 = mine_one(&ctx, "raw(53)");
    let before_hex = dispatch(&ctx, "getblockheader", vec![json!(hash_a2), json!(false)]).unwrap();
    let target = hash_a2.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(54)");
    });
    let after_hex = dispatch(&ctx, "getblockheader", vec![json!(hash_a2), json!(false)]).unwrap();
    assert_eq!(
        after_hex, before_hex,
        "non-verbose getblockheader must return requested block header, not replacement"
    );

    // Late tip advance before ActiveAt::finish updates confirmations and nextblockhash.
    let hash_c = mine_one(&ctx, "raw(55)");
    before_next_getblock_finish(|ctx: &RpcContext| {
        let _ = mine_one(ctx, "raw(56)");
    });
    let hdr_c = dispatch(&ctx, "getblockheader", vec![json!(hash_c), json!(true)]).unwrap();
    let next_hash = dispatch(&ctx, "getbestblockhash", vec![]).unwrap();
    assert_eq!(hdr_c["hash"], json!(hash_c), "{hdr_c}");
    assert_eq!(hdr_c["confirmations"], json!(2), "{hdr_c}");
    assert_eq!(hdr_c["nextblockhash"], next_hash, "{hdr_c}");

    // Late reorg before ActiveAt::finish falls back cleanly to the off-chain header.
    let hash_d = mine_one(&ctx, "raw(57)");
    let target = hash_d.clone();
    before_next_getblock_finish(move |ctx: &RpcContext| {
        let _ = replace_tip(ctx, &target, "raw(58)");
    });
    let hdr_d = dispatch(&ctx, "getblockheader", vec![json!(hash_d), json!(true)]).unwrap();
    assert_eq!(hdr_d["hash"], json!(hash_d), "{hdr_d}");
    assert_eq!(hdr_d["confirmations"], json!(-1), "{hdr_d}");
    assert!(hdr_d.get("nextblockhash").is_none(), "{hdr_d}");

    // Unreadable slots_around at ActiveAt::finish is -32603, not a disconnected header.
    let tip = dispatch(&ctx, "getbestblockhash", vec![]).unwrap();
    before_next_getblock_finish(|ctx: &RpcContext| ctx.query.fail_next_header_read_cancelled());
    let err = dispatch(&ctx, "getblockheader", vec![tip, json!(true)])
        .expect_err("unreadable tip sample must fail getblockheader");
    assert_eq!(err["code"], ERR_INTERNAL, "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rest_block_serves_requested_hash_across_reorg_and_stale_lookup() {
    let (ctx, dir, _hub) = ctx_regtest_hub();

    // `.bin` across a mid-call reorg right after height_of_hash.
    let hash_a = mine_one(&ctx, "raw(51)");
    let target = hash_a.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(52)");
    });
    let bin = dispatch_rest(&ctx, &format!("/rest/block/{hash_a}.bin"), "", &[]);
    assert_eq!(bin.status, StatusCode::OK);
    let blk_a: Block = deserialize(&bin.body).expect("decode .bin block");
    assert_eq!(
        blk_a.block_hash().to_string(),
        hash_a,
        "rest::block .bin must return requested block A, not replacement block B"
    );

    // `.hex` across a mid-call reorg right after height_of_hash.
    let hash_a2 = mine_one(&ctx, "raw(53)");
    let target = hash_a2.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(54)");
    });
    let (st, hex_body) = rest_text(&ctx, &format!("/rest/block/{hash_a2}.hex"), "");
    assert_eq!(st, StatusCode::OK, "{hex_body}");
    let blk_a2: Block =
        deserialize(&rbitcoin_primitives::hex_decode(hex_body.trim()).unwrap()).unwrap();
    assert_eq!(
        blk_a2.block_hash().to_string(),
        hash_a2,
        "rest::block .hex must return requested block A2, not replacement block B2"
    );

    // `.json` and `/rest/block/notxdetails/` are already pinned via getblock.
    let hash_a3 = mine_one(&ctx, "raw(55)");
    let target = hash_a3.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(56)");
    });
    let (st, json_body) = rest_text(&ctx, &format!("/rest/block/{hash_a3}.json"), "");
    assert_eq!(st, StatusCode::OK, "{json_body}");
    let v: serde_json::Value = serde_json::from_str(&json_body).unwrap();
    assert_eq!(v["hash"], json!(hash_a3), "{v}");
    assert_eq!(v["confirmations"], json!(-1), "{v}");

    // Stale block lookup after reorg matches Core/getblock in .bin, .hex, and .json.
    let stale_bin = dispatch_rest(&ctx, &format!("/rest/block/{hash_a}.bin"), "", &[]);
    assert_eq!(stale_bin.status, StatusCode::OK);
    let stale_blk: Block = deserialize(&stale_bin.body).unwrap();
    assert_eq!(stale_blk.block_hash().to_string(), hash_a);
    let (st, stale_hex) = rest_text(&ctx, &format!("/rest/block/{hash_a}.hex"), "");
    assert_eq!(st, StatusCode::OK, "{stale_hex}");
    assert_eq!(
        stale_hex.trim(),
        rbitcoin_primitives::hex_encode(&stale_bin.body)
    );
    let (st, missing) = rest_text(&ctx, &format!("/rest/block/{}.bin", "ab".repeat(32)), "");
    assert_eq!(st, StatusCode::NOT_FOUND, "{missing}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn decode_rest_headers_bin(bytes: &[u8]) -> Vec<BlockHeader> {
    let (chunks, rem) = bytes.as_chunks::<80>();
    assert!(rem.is_empty(), "headers bytes len {}", bytes.len());
    chunks
        .iter()
        .map(|chunk| deserialize::<BlockHeader>(chunk).expect("decode 80-byte header"))
        .collect()
}

#[test]
fn rest_headers_pins_start_hash_and_chains_prev_blockhash_across_reorgs() {
    let (ctx, dir, _hub) = ctx_regtest_hub();

    // Case 1: reorg replaces start block right after height_of_hash -> 400 Invalid hash.
    for (idx, ext) in ["bin", "hex", "json"].into_iter().enumerate() {
        let start_a = mine_one(&ctx, &format!("raw({})", 51 + idx * 2));
        let replace_desc = format!("raw({})", 52 + idx * 2);
        let target = start_a.clone();
        let ctx_reorg = ctx_shared(&ctx);
        after_next_height_of_hash_hit(move |_| {
            let _ = replace_tip(&ctx_reorg, &target, &replace_desc);
        });
        let (st, body) = rest_text(&ctx, &format!("/rest/headers/2/{start_a}.{ext}"), "");
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "rest::headers .{ext} must reject moved start hash, not serve replacement: {body}"
        );
        assert!(body.contains("Invalid hash"), "{body}");
    }

    // Case 2: mid-loop reorg switches branch A1->A2 to B1->B2 after reading A1.
    // The reply must stop after A1 and never mix A1 with B2.
    for (idx, ext) in ["bin", "hex", "json"].into_iter().enumerate() {
        let a1 = mine_one(&ctx, &format!("raw({})", 61 + idx * 4));
        let _a2 = mine_one(&ctx, &format!("raw({})", 62 + idx * 4));
        let b1_desc = format!("raw({})", 63 + idx * 4);
        let b2_desc = format!("raw({})", 64 + idx * 4);
        let target = a1.clone();
        before_next_rest_header_continue(move |ctx: &RpcContext| {
            dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
            let _ = mine_one(ctx, &b1_desc);
            let _ = mine_one(ctx, &b2_desc);
        });
        let reply = dispatch_rest(&ctx, &format!("/rest/headers/2/{a1}.{ext}"), "", &[]);
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "mid-loop branch switch .{ext}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        match ext {
            "bin" => {
                let hdrs = decode_rest_headers_bin(&reply.body);
                assert_eq!(hdrs.len(), 1, "must not append B2 onto A1");
                assert_eq!(hdrs[0].block_hash().to_string(), a1);
            }
            "hex" => {
                let text = String::from_utf8(reply.body).unwrap();
                let hdrs =
                    decode_rest_headers_bin(&rbitcoin_primitives::hex_decode(text.trim()).unwrap());
                assert_eq!(hdrs.len(), 1, "must not append B2 onto A1");
                assert_eq!(hdrs[0].block_hash().to_string(), a1);
            }
            "json" => {
                let arr: Vec<serde_json::Value> = serde_json::from_slice(&reply.body).unwrap();
                assert_eq!(arr.len(), 1, "must not append B2 onto A1: {arr:?}");
                assert_eq!(arr[0]["hash"], json!(a1));
            }
            _ => unreachable!(),
        }
    }

    // Stable chain still returns contiguous headers linked by prev_blockhash.
    let tip_h = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap();
    let h_prev = dispatch(&ctx, "getblockhash", vec![json!(tip_h - 1)])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let h_tip = dispatch(&ctx, "getblockhash", vec![json!(tip_h)])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let bin = dispatch_rest(&ctx, &format!("/rest/headers/2/{h_prev}.bin"), "", &[]);
    assert_eq!(bin.status, StatusCode::OK);
    let hdrs = decode_rest_headers_bin(&bin.body);
    assert_eq!(hdrs.len(), 2);
    assert_eq!(hdrs[0].block_hash().to_string(), h_prev);
    assert_eq!(hdrs[1].block_hash().to_string(), h_tip);
    assert_eq!(hdrs[1].prev_blockhash, hdrs[0].block_hash());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rest_headers_json_does_not_mix_branches_on_reorg_after_collect() {
    let (ctx, dir, _hub) = ctx_regtest_hub();

    // Case 1: partial tail reorg between collect and JSON formatting.
    // A1 stays active while A2 is replaced by B2. The JSON array must not mix
    // A1's active nextblockhash=B2 with A2 in the next element.
    let a1 = mine_one(&ctx, "raw(51)");
    let a2 = mine_one(&ctx, "raw(52)");
    let target = a2.clone();
    before_next_rest_headers_encode(move |ctx: &RpcContext| {
        let _ = replace_tip(ctx, &target, "raw(53)");
    });
    let (st, body) = rest_text(&ctx, &format!("/rest/headers/2/{a1}.json"), "");
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(arr.len(), 2, "{arr:?}");
    assert_eq!(arr[0]["hash"], json!(a1));
    assert_eq!(arr[1]["hash"], json!(a2));
    assert_eq!(arr[1]["previousblockhash"], json!(a1));
    assert_eq!(
        arr[0]["confirmations"],
        json!(-1),
        "partial tail reorg must mark the whole batch disconnected: {arr:?}"
    );
    assert_eq!(arr[1]["confirmations"], json!(-1), "{arr:?}");
    assert!(
        arr[0].get("nextblockhash").is_none(),
        "A1 must not point nextblockhash at replacement B2 while A2 follows: {arr:?}"
    );
    assert!(arr[1].get("nextblockhash").is_none(), "{arr:?}");

    // Case 2: whole-batch reorg between collect and JSON formatting.
    let c1 = mine_one(&ctx, "raw(54)");
    let c2 = mine_one(&ctx, "raw(55)");
    let c1_expected_cw = dispatch(&ctx, "getblockheader", vec![json!(c1), json!(true)]).unwrap()
        ["chainwork"]
        .clone();
    let c2_expected_cw = dispatch(&ctx, "getblockheader", vec![json!(c2), json!(true)]).unwrap()
        ["chainwork"]
        .clone();
    let target = c1.clone();
    before_next_rest_headers_encode(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        let _ = mine_one(ctx, "raw(56)");
        let _ = mine_one(ctx, "raw(57)");
    });
    let (st, body) = rest_text(&ctx, &format!("/rest/headers/2/{c1}.json"), "");
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(arr.len(), 2, "{arr:?}");
    assert_eq!(arr[0]["hash"], json!(c1));
    assert_eq!(arr[1]["hash"], json!(c2));
    assert_eq!(arr[1]["previousblockhash"], json!(c1));
    assert_eq!(arr[0]["confirmations"], json!(-1));
    assert_eq!(arr[1]["confirmations"], json!(-1));
    assert!(arr[0].get("nextblockhash").is_none());
    assert!(arr[1].get("nextblockhash").is_none());
    assert_eq!(arr[0]["chainwork"], c1_expected_cw);
    assert_eq!(arr[1]["chainwork"], c2_expected_cw);

    // Case 3: stable batch matches getblockheader(..., true) field-for-field.
    let tip_h = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap();
    let h_prev = dispatch(&ctx, "getblockhash", vec![json!(tip_h - 1)])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let h_tip = dispatch(&ctx, "getblockhash", vec![json!(tip_h)])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let expected_prev = dispatch(&ctx, "getblockheader", vec![json!(h_prev), json!(true)]).unwrap();
    let expected_tip = dispatch(&ctx, "getblockheader", vec![json!(h_tip), json!(true)]).unwrap();
    let (st, body) = rest_text(&ctx, &format!("/rest/headers/2/{h_prev}.json"), "");
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(arr, vec![expected_prev, expected_tip]);

    let _ = std::fs::remove_dir_all(&dir);
}

fn unstamp_height(ctx: &RpcContext, height: u32) {
    let fk = ctx.query.block_tx_fks(Height(height)).unwrap()[0];
    ctx.query
        .store()
        .write_txstat_row(
            fk,
            &TxStatRow {
                fee_sat: 0,
                base: 0,
                wit_extra: 0,
            },
        )
        .unwrap();
    assert!(ctx
        .query
        .stamped_txstat_block(Height(height))
        .unwrap()
        .is_none());
}

fn assert_blockstats_changed_err(err: serde_json::Value, label: &str) {
    assert_eq!(err["code"], json!(ERR_MISC), "{label}: {err}");
    assert_eq!(
        err["message"],
        json!("block changed during getblockstats"),
        "{label}: {err}"
    );
}

#[test]
fn getblockstats_pins_block_across_reorgs_by_hash_and_by_height() {
    let (ctx, dir, _hub) = ctx_from_mature_pad(300_000_000);
    let parent_sat = generated_coinbase_value(&ctx, 1);
    let (spend_hex, _) = mature_coinbase_spend(
        &ctx,
        parent_sat - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    dispatch(&ctx, "sendrawtransaction", vec![json!(spend_hex)]).unwrap();
    let hash_a = mine_one(&ctx, "raw(51)");
    let height = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;

    // Stable chain: by-hash and by-height agree on both stamped and unstamped paths.
    let stable_by_hash = dispatch(&ctx, "getblockstats", vec![json!(hash_a)]).unwrap();
    let stable_by_height = dispatch(&ctx, "getblockstats", vec![json!(height)]).unwrap();
    assert_eq!(stable_by_hash, stable_by_height);
    assert_eq!(stable_by_hash["blockhash"], json!(hash_a));
    assert_eq!(stable_by_hash["txs"], json!(2));
    assert_eq!(stable_by_hash["totalfee"], json!(1_500));

    // Case 1: by-hash, stamped path, reorg right after parse_hash_or_height.
    let target = hash_a.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(52)");
    });
    let err = dispatch(&ctx, "getblockstats", vec![json!(hash_a)])
        .expect_err("by-hash stamped getblockstats must fail on reorg, not return B");
    assert_blockstats_changed_err(err, "by-hash stamped post-lookup");

    // Case 2: by-hash, unstamped/reconstructed path, reorg right after parse_hash_or_height.
    let hash_a2 = mine_one(&ctx, "raw(53)");
    let height2 = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    unstamp_height(&ctx, height2);
    let target = hash_a2.clone();
    let ctx_reorg = ctx_shared(&ctx);
    after_next_height_of_hash_hit(move |_| {
        let _ = replace_tip(&ctx_reorg, &target, "raw(54)");
    });
    let err = dispatch(&ctx, "getblockstats", vec![json!(hash_a2)])
        .expect_err("by-hash unstamped getblockstats must fail on reorg, not return B");
    assert_blockstats_changed_err(err, "by-hash unstamped post-lookup");

    // Case 3: stamped path, mid-call reorg after loading txstat (by-height and by-hash).
    for (idx, by_hash) in [false, true].into_iter().enumerate() {
        let blk_hash = mine_one(&ctx, &format!("raw({})", 55 + idx * 2));
        let blk_h = dispatch(&ctx, "getblockcount", vec![])
            .unwrap()
            .as_u64()
            .unwrap() as u32;
        assert!(ctx
            .query
            .stamped_txstat_block(Height(blk_h))
            .unwrap()
            .is_some());
        let target = blk_hash.clone();
        let replace_desc = format!("raw({})", 56 + idx * 2);
        before_next_blockstats_compute(move |ctx: &RpcContext| {
            let _ = replace_tip(ctx, &target, &replace_desc);
        });
        let arg = if by_hash {
            json!(blk_hash)
        } else {
            json!(blk_h)
        };
        let err = dispatch(&ctx, "getblockstats", vec![arg])
            .expect_err("mid-call reorg on stamped getblockstats must fail");
        assert_blockstats_changed_err(err, &format!("stamped mid-call by_hash={by_hash}"));
    }

    // Case 4: unstamped/reconstructed path, mid-call reorg after reconstructing block A
    // (2 txs -> 1 tx coinbase-only replacement B) before prevout_map_for_block.
    for (idx, by_hash) in [false, true].into_iter().enumerate() {
        let cb_h = 2 + idx as u32;
        let cb_val = generated_coinbase_value(&ctx, cb_h);
        let (tx_hex, _) = super::spend_generated_coinbase(
            &ctx,
            cb_h,
            cb_val - 2_000,
            rbitcoin_consensus::testutil::op_true_script(),
        );
        dispatch(&ctx, "sendrawtransaction", vec![json!(tx_hex)]).unwrap();
        let blk_hash = mine_one(&ctx, &format!("raw({})", 61 + idx * 2));
        let blk_h = dispatch(&ctx, "getblockcount", vec![])
            .unwrap()
            .as_u64()
            .unwrap() as u32;
        unstamp_height(&ctx, blk_h);
        let target = blk_hash.clone();
        let replace_desc = format!("raw({})", 62 + idx * 2);
        before_next_blockstats_compute(move |ctx: &RpcContext| {
            // Reorg to a coinbase-only replacement block (1 tx vs 2 txs).
            dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
            let _ = dispatch(ctx, "generateblock", vec![json!(replace_desc), json!([])]).unwrap();
        });
        let arg = if by_hash {
            json!(blk_hash)
        } else {
            json!(blk_h)
        };
        let err = dispatch(&ctx, "getblockstats", vec![arg])
            .expect_err("mid-call reorg on unstamped getblockstats must fail cleanly");
        assert_blockstats_changed_err(err, &format!("unstamped mid-call by_hash={by_hash}"));
    }

    // Stable unstamped path still reconstructs, computes stats, and lazy-stamps.
    let tip_h = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    let tip_hash = dispatch(&ctx, "getblockhash", vec![json!(tip_h)]).unwrap();
    unstamp_height(&ctx, tip_h);
    let rebuilt = dispatch(&ctx, "getblockstats", vec![tip_hash.clone()]).unwrap();
    assert_eq!(rebuilt["blockhash"], tip_hash);
    assert!(ctx
        .query
        .stamped_txstat_block(Height(tip_h))
        .unwrap()
        .is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

fn block_coinbase_txid(ctx: &RpcContext, block_hash: &str) -> String {
    dispatch(ctx, "getblock", vec![json!(block_hash), json!(1)]).unwrap()["tx"][0]
        .as_str()
        .unwrap()
        .to_string()
}

fn height_coinbase_txid(ctx: &RpcContext, height: u32) -> String {
    let hash = dispatch(ctx, "getblockhash", vec![json!(height)])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    block_coinbase_txid(ctx, &hash)
}

fn tip_height_u32(ctx: &RpcContext) -> u32 {
    dispatch(ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32
}

fn tip_hash_str(ctx: &RpcContext) -> String {
    dispatch(ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

fn coinbase_spend_with_op_return(ctx: &RpcContext, height: u32) -> (String, String) {
    let parent_sat = generated_coinbase_value(ctx, height);
    let (_, mut tx) = spend_generated_coinbase(
        ctx,
        height,
        parent_sat - 2_000,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x02, 0xde, 0xad]),
    });
    let txid = tx.compute_txid().to_string();
    let hex = rbitcoin_primitives::hex_encode(bitcoin::consensus::encode::serialize(&tx));
    (hex, txid)
}

fn assert_gettxout_orphaned_coinbase_reorg(ctx: &RpcContext) {
    for (idx, include_mempool) in [false, true].into_iter().enumerate() {
        let hash_a = mine_one(ctx, &format!("raw({})", 51 + idx * 2));
        let cb_a = block_coinbase_txid(ctx, &hash_a);
        let replace_desc = format!("raw({})", 52 + idx * 2);
        let target = hash_a.clone();
        after_next_gettxout_fk_lookup(move |ctx: &RpcContext| {
            let _ = replace_tip(ctx, &target, &replace_desc);
        });
        let got = dispatch(
            ctx,
            "gettxout",
            vec![json!(cb_a), json!(0), json!(include_mempool)],
        )
        .unwrap();
        assert!(
            got.is_null(),
            "orphaned coinbase must be null across reorg (include_mempool={include_mempool}): {got}"
        );
    }
}

fn assert_gettxout_non_coinbase_reorg(ctx: &RpcContext) -> String {
    let (tx_hex, txid) = coinbase_spend_with_op_return(ctx, 1);
    let hash_a = dispatch(
        ctx,
        "generateblock",
        vec![json!("raw(55)"), json!([tx_hex])],
    )
    .unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let target = hash_a.clone();
    after_next_gettxout_fk_lookup(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        dispatch(ctx, "generateblock", vec![json!("raw(56)"), json!([])]).unwrap();
    });
    let off_chain = dispatch(ctx, "gettxout", vec![json!(txid), json!(0), json!(false)]).unwrap();
    assert!(
        off_chain.is_null(),
        "include_mempool=false must return null for disconnected tx: {off_chain}"
    );
    let mem_only = dispatch(ctx, "gettxout", vec![json!(txid), json!(0), json!(true)]).unwrap();
    assert_eq!(mem_only["confirmations"], json!(0), "{mem_only}");
    assert_eq!(
        mem_only["bestblock"],
        json!(tip_hash_str(ctx)),
        "{mem_only}"
    );
    assert_eq!(mem_only["coinbase"], json!(false), "{mem_only}");

    let hash_a2 = mine_one(ctx, "raw(57)");
    let target = hash_a2.clone();
    after_next_gettxout_fk_lookup(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        dispatch(ctx, "generateblock", vec![json!("raw(58)"), json!([])]).unwrap();
    });
    let reorged_mem = dispatch(ctx, "gettxout", vec![json!(txid), json!(0), json!(true)]).unwrap();
    assert_eq!(
        reorged_mem["confirmations"],
        json!(0),
        "disconnected non-coinbase in mempool must report confirmations=0, not tip+1: {reorged_mem}"
    );
    assert_eq!(
        reorged_mem["bestblock"],
        json!(tip_hash_str(ctx)),
        "{reorged_mem}"
    );
    assert_eq!(reorged_mem["coinbase"], json!(false), "{reorged_mem}");
    txid
}

fn assert_gettxout_mempool_spend_and_restore(ctx: &RpcContext) -> (String, String, String) {
    let cb2_txid = height_coinbase_txid(ctx, 2);
    let cb2_val = generated_coinbase_value(ctx, 2);
    let (spend2_hex, _) = spend_generated_coinbase(
        ctx,
        2,
        cb2_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    dispatch(ctx, "sendrawtransaction", vec![json!(spend2_hex)]).unwrap();
    after_next_gettxout_fk_lookup(|ctx: &RpcContext| {
        let _ = mine_one(ctx, "raw(59)");
    });
    let spent_mid = dispatch(
        ctx,
        "gettxout",
        vec![json!(cb2_txid), json!(0), json!(true)],
    )
    .unwrap();
    assert!(
        spent_mid.is_null(),
        "coin spent by mempool tx mined mid-call must be null: {spent_mid}"
    );

    let hash_c = mine_one(ctx, "raw(60)");
    let cb_c = block_coinbase_txid(ctx, &hash_c);
    let target = hash_c.clone();
    after_next_gettxout_fk_lookup(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        dispatch(ctx, "reconsiderblock", vec![json!(target)]).unwrap();
    });
    let restored = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0), json!(false)]).unwrap();
    assert_eq!(restored["bestblock"], json!(hash_c), "{restored}");
    assert_eq!(restored["confirmations"], json!(1), "{restored}");
    assert_eq!(restored["coinbase"], json!(true), "{restored}");
    (cb2_txid, hash_c, cb_c)
}

fn assert_utxo_busy_rpc_and_rest(ctx: &RpcContext, cb_c: &str, expected: &str) {
    let err = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0)]).unwrap_err();
    assert_eq!(err["code"], json!(ERR_MISC), "{err}");
    assert_eq!(err["message"], json!(expected), "{err}");
    let (st, body) = rest_text(
        ctx,
        &format!("/rest/getutxos/checkmempool/{cb_c}-0.json"),
        "",
    );
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains(expected), "{body}");
}

fn assert_utxo_settle_and_head_lag_guards(ctx: &RpcContext, hash_c: &str, cb_c: &str) {
    let drained = ctx.query.head_drain_fk();
    ctx.query
        .head_drain_fk
        .store(0, std::sync::atomic::Ordering::Release);
    assert_utxo_busy_rpc_and_rest(ctx, cb_c, "chain view moved");
    ctx.query
        .head_drain_fk
        .store(drained, std::sync::atomic::Ordering::Release);
    let after_drain = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0)]).unwrap();
    assert_eq!(after_drain["bestblock"], json!(hash_c), "{after_drain}");

    let mp = &ctx.mempool;
    let cb3_txid = height_coinbase_txid(ctx, 3);
    let cb3_val = generated_coinbase_value(ctx, 3);
    let (spend3_hex, _) = spend_generated_coinbase(
        ctx,
        3,
        cb3_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    let waited = std::thread::scope(|scope| {
        let hold = mp.template_hold();
        let reader = scope.spawn(|| {
            dispatch(
                ctx,
                "gettxout",
                vec![json!(cb3_txid), json!(0), json!(true)],
            )
            .unwrap()
        });
        let t0 = std::time::Instant::now();
        while mp.settle_waiters() == 0 && t0.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::yield_now();
        }
        assert!(mp.settle_waiters() > 0, "gettxout must wait on pool settle");
        dispatch(ctx, "sendrawtransaction", vec![json!(spend3_hex)]).unwrap();
        drop(hold);
        reader.join().unwrap()
    });
    assert!(
        waited.is_null(),
        "gettxout must wait for template_hold settle before reading coin: {waited}"
    );

    after_next_gettxout_fk_lookup(|ctx: &RpcContext| {
        let _hold = ctx.mempool.template_hold();
    });
    let after_settle_bump = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0)]).unwrap();
    assert_eq!(
        after_settle_bump["bestblock"],
        json!(hash_c),
        "{after_settle_bump}"
    );

    mp.set_settle_wait_max(std::time::Duration::ZERO);
    {
        let _hold = mp.template_hold();
        assert_utxo_busy_rpc_and_rest(ctx, cb_c, "chain view moved");
    }
    mp.set_settle_wait_max(rbitcoin_net::SETTLE_WAIT_MAX);
    let after_hold = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0)]).unwrap();
    assert_eq!(after_hold["bestblock"], json!(hash_c), "{after_hold}");
}

fn assert_gettxout_stable_and_view_guards(
    ctx: &RpcContext,
    txid: &str,
    cb2_txid: &str,
    hash_c: &str,
    cb_c: &str,
) {
    let confirmed_tx = dispatch(ctx, "gettxout", vec![json!(txid), json!(0)]).unwrap();
    assert_eq!(confirmed_tx["bestblock"], json!(hash_c), "{confirmed_tx}");
    assert!(
        confirmed_tx["confirmations"].as_u64().unwrap() >= 2,
        "{confirmed_tx}"
    );
    assert_eq!(confirmed_tx["coinbase"], json!(false), "{confirmed_tx}");
    for (label, args) in [
        ("confirmed OP_RETURN", vec![json!(txid), json!(1)]),
        ("OOB vout", vec![json!(txid), json!(99)]),
        (
            "confirmed spent coin",
            vec![json!(cb2_txid), json!(0), json!(false)],
        ),
        (
            "genesis coinbase",
            vec![json!(height_coinbase_txid(ctx, 0)), json!(0)],
        ),
    ] {
        let out = dispatch(ctx, "gettxout", args).unwrap();
        assert!(out.is_null(), "{label} must be null: {out}");
    }

    {
        let _hold = ctx.query.store().hold_utxo_view();
        assert_utxo_busy_rpc_and_rest(ctx, cb_c, "chain view moved");
    }
    let pending_token = ctx
        .query
        .store()
        .note_spend_annotate_pending(tip_height_u32(ctx));
    assert_utxo_busy_rpc_and_rest(ctx, cb_c, "spend annotations pending");
    ctx.query
        .store()
        .clear_spend_annotate_pending(pending_token);
    let after_clear = dispatch(ctx, "gettxout", vec![json!(cb_c), json!(0)]).unwrap();
    assert_eq!(after_clear["bestblock"], json!(hash_c), "{after_clear}");
    assert_eq!(after_clear["confirmations"], json!(1), "{after_clear}");

    assert_utxo_settle_and_head_lag_guards(ctx, hash_c, cb_c);

    let (empty_ctx, empty_dir) = ctx_empty();
    assert!(
        dispatch(&empty_ctx, "gettxout", vec![json!(cb_c), json!(0)])
            .unwrap()
            .is_null(),
        "empty store gettxout must return null"
    );
    let (st, body) = rest_text(&empty_ctx, &format!("/rest/getutxos/{cb_c}-0.json"), "");
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.contains("no tip"), "{body}");
    let _ = std::fs::remove_dir_all(&empty_dir);
}

#[test]
fn gettxout_reorg_after_fk_lookup_does_not_return_orphaned_coin() {
    let (ctx, dir, _hub) = ctx_from_mature_pad(300_000_000);
    assert_gettxout_orphaned_coinbase_reorg(&ctx);
    let txid = assert_gettxout_non_coinbase_reorg(&ctx);
    let (cb2_txid, hash_c, cb_c) = assert_gettxout_mempool_spend_and_restore(&ctx);
    assert_gettxout_stable_and_view_guards(&ctx, &txid, &cb2_txid, &hash_c, &cb_c);
    let _ = std::fs::remove_dir_all(&dir);
}

fn rest_getutxos_json(ctx: &RpcContext, path: &str) -> serde_json::Value {
    let (st, body) = rest_text(ctx, path, "");
    assert_eq!(st, StatusCode::OK, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

fn assert_rest_getutxos_reorg_cases(ctx: &RpcContext) {
    let cb1_txid = height_coinbase_txid(ctx, 1);
    let cb1_val = generated_coinbase_value(ctx, 1);
    let (spend1_hex, _) = spend_generated_coinbase(
        ctx,
        1,
        cb1_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    let hash_a = mine_one(ctx, "raw(51)");
    let height_a = tip_height_u32(ctx);
    let cb_a = block_coinbase_txid(ctx, &hash_a);
    let target = hash_a.clone();
    before_next_utxo_batch_continue(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        dispatch(
            ctx,
            "generateblock",
            vec![json!("raw(52)"), json!([spend1_hex])],
        )
        .unwrap();
    });
    let got = rest_getutxos_json(ctx, &format!("/rest/getutxos/{cb_a}-0/{cb1_txid}-0.json"));
    assert_eq!(got["chainHeight"], json!(height_a), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("00"), "{got}");
    assert_eq!(got["utxos"], json!([]), "{got}");

    let cb2_txid = height_coinbase_txid(ctx, 2);
    let hash_a2 = mine_one(ctx, "raw(53)");
    let height_a2 = tip_height_u32(ctx);
    let cb_a2 = block_coinbase_txid(ctx, &hash_a2);
    let target = hash_a2.clone();
    before_next_utxo_batch_continue(move |ctx: &RpcContext| {
        let _ = replace_tip(ctx, &target, "raw(54)");
    });
    let got = rest_getutxos_json(ctx, &format!("/rest/getutxos/{cb2_txid}-0/{cb_a2}-0.json"));
    assert_eq!(got["chainHeight"], json!(height_a2), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("10"), "{got}");
    assert_eq!(got["utxos"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(2), "{got}");
}

fn assert_rest_getutxos_tip_advance_cases(ctx: &RpcContext) -> (u32, String, String) {
    let (tx3_hex, tx3_txid) = coinbase_spend_with_op_return(ctx, 3);
    let hash_d = dispatch(
        ctx,
        "generateblock",
        vec![json!("raw(55)"), json!([tx3_hex])],
    )
    .unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let height_d = tip_height_u32(ctx);
    let cb_d = block_coinbase_txid(ctx, &hash_d);
    before_next_utxo_batch_continue(|ctx: &RpcContext| {
        let _ = mine_one(ctx, "raw(56)");
        let _ = mine_one(ctx, "raw(57)");
    });
    let got = rest_getutxos_json(ctx, &format!("/rest/getutxos/{cb_d}-0/{tx3_txid}-0.json"));
    assert_eq!(got["chainHeight"], json!(height_d + 2), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("11"), "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(height_d), "{got}");
    assert_eq!(
        got["utxos"][1]["height"],
        json!(height_d),
        "mid-batch tip advance must not skew creation height: {got}"
    );

    let cb4_txid = height_coinbase_txid(ctx, 4);
    let cb4_val = generated_coinbase_value(ctx, 4);
    let (spend4_hex, _) = spend_generated_coinbase(
        ctx,
        4,
        cb4_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    before_next_utxo_batch_continue(move |ctx: &RpcContext| {
        dispatch(
            ctx,
            "generateblock",
            vec![json!("raw(58)"), json!([spend4_hex])],
        )
        .unwrap();
    });
    let got = rest_getutxos_json(ctx, &format!("/rest/getutxos/{cb_d}-0/{cb4_txid}-0.json"));
    assert_eq!(got["chainHeight"], json!(tip_height_u32(ctx)), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("10"), "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(height_d), "{got}");
    (height_d, cb_d, tx3_txid)
}

fn assert_rest_getutxos_checkmempool_and_stable(
    ctx: &RpcContext,
    height_d: u32,
    cb_d: &str,
    tx3_txid: &str,
) {
    let cb5_txid = height_coinbase_txid(ctx, 5);
    let cb5_val = generated_coinbase_value(ctx, 5);
    let (spend5_hex, spend5_tx) = spend_generated_coinbase(
        ctx,
        5,
        cb5_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    let m_txid = spend5_tx.compute_txid().to_string();
    dispatch(ctx, "sendrawtransaction", vec![json!(spend5_hex)]).unwrap();
    before_next_utxo_batch_continue(|ctx: &RpcContext| {
        let _ = mine_one(ctx, "raw(59)");
    });
    let got = rest_getutxos_json(
        ctx,
        &format!("/rest/getutxos/checkmempool/{cb_d}-0/{m_txid}-0/{cb5_txid}-0.json"),
    );
    let mined_h = tip_height_u32(ctx);
    assert_eq!(got["chainHeight"], json!(mined_h), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("110"), "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(height_d), "{got}");
    assert_eq!(got["utxos"][1]["height"], json!(mined_h), "{got}");

    let cb6_val = generated_coinbase_value(ctx, 6);
    let (tx6_hex, tx6) = spend_generated_coinbase(
        ctx,
        6,
        cb6_val - 1_500,
        rbitcoin_consensus::testutil::op_true_script(),
    );
    let tx6_id = tx6.compute_txid().to_string();
    let hash_a6 = dispatch(
        ctx,
        "generateblock",
        vec![json!("raw(60)"), json!([tx6_hex])],
    )
    .unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let cb_a6 = block_coinbase_txid(ctx, &hash_a6);
    let target = hash_a6.clone();
    before_next_utxo_batch_continue(move |ctx: &RpcContext| {
        dispatch(ctx, "invalidateblock", vec![json!(target)]).unwrap();
        dispatch(ctx, "generateblock", vec![json!("raw(61)"), json!([])]).unwrap();
    });
    let got = rest_getutxos_json(
        ctx,
        &format!("/rest/getutxos/checkmempool/{tx6_id}-0/{cb_a6}-0.json"),
    );
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("10"), "{got}");
    assert_eq!(got["utxos"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(MEMPOOL_HEIGHT), "{got}");

    let got = rest_getutxos_json(
        ctx,
        &format!("/rest/getutxos/checkmempool/{cb_d}-0/{cb5_txid}-0/{tx6_id}-0/{tx3_txid}-1.json"),
    );
    assert_eq!(got["chainHeight"], json!(tip_height_u32(ctx)), "{got}");
    assert_eq!(got["chaintipHash"], json!(tip_hash_str(ctx)), "{got}");
    assert_eq!(got["bitmap"], json!("1010"), "{got}");
    assert_eq!(got["utxos"][0]["height"], json!(height_d), "{got}");
    assert_eq!(got["utxos"][1]["height"], json!(MEMPOOL_HEIGHT), "{got}");

    for bad in [
        "/rest/getutxos/not-a-vout.json",
        "/rest/getutxos/no_dash.json",
        "/rest/getutxos/abcd-0.json",
    ] {
        let (st, _) = rest_text(ctx, bad, "");
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[test]
fn rest_getutxos_shares_one_pinned_tip_across_reorgs_and_tip_advances() {
    let (ctx, dir, _hub) = ctx_from_mature_pad(300_000_000);
    assert_rest_getutxos_reorg_cases(&ctx);
    let (height_d, cb_d, tx3_txid) = assert_rest_getutxos_tip_advance_cases(&ctx);
    assert_rest_getutxos_checkmempool_and_stable(&ctx, height_d, &cb_d, &tx3_txid);
    let _ = std::fs::remove_dir_all(&dir);
}
