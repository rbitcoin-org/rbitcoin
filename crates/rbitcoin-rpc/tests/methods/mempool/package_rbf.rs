use super::super::{dispatch, gen_one, generated_coinbase_txid, mature_ctx, rpc_ok};
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Transaction, Txid};
use rbitcoin_consensus::testutil::{op_true_out, tx_in_max, tx_in_rbf, tx_v2};
use rbitcoin_rpc::methods::{hash_hex_display, RpcContext};
use serde_json::{json, Value};

const COINBASE: u64 = 50_0000_0000;

#[derive(Clone, Copy)]
struct Coin {
    outpoint: OutPoint,
    value: u64,
}

impl Coin {
    fn of(tx: &Transaction, vout: u32) -> Self {
        Self {
            outpoint: OutPoint::new(tx.compute_txid(), vout),
            value: tx.output[vout as usize].value.to_sat(),
        }
    }
}

fn hex(tx: &Transaction) -> Value {
    json!(rbitcoin_primitives::hex_encode(serialize(tx)))
}

fn submit(ctx: &RpcContext, txs: &[&Transaction]) -> Value {
    let hexes: Vec<Value> = txs.iter().map(|tx| hex(tx)).collect();
    dispatch(ctx, "submitpackage", vec![json!(hexes)]).unwrap()
}

fn txid_hex(tx: &Transaction) -> String {
    hash_hex_display(&tx.compute_txid().to_byte_array())
}

/// The coinbase output at regtest height 1, the pad's one mature coin.
fn mature_coinbase(ctx: &RpcContext) -> Coin {
    Coin {
        outpoint: OutPoint::new(Txid::from_byte_array(generated_coinbase_txid(ctx, 1)), 0),
        value: COINBASE,
    }
}

/// Confirms a split of the mature coinbase into `n` coins.
fn confirmed_coins(ctx: &RpcContext, n: u64) -> Vec<Coin> {
    let cb = mature_coinbase(ctx);
    let each = (cb.value - 10_000) / n;
    let split = tx_v2(
        vec![tx_in_max(cb.outpoint.txid, cb.outpoint.vout)],
        (0..n).map(|_| op_true_out(each)).collect(),
    );
    rpc_ok(ctx, "sendrawtransaction", vec![hex(&split)]);
    gen_one(ctx);
    (0..n as u32).map(|vout| Coin::of(&split, vout)).collect()
}

/// A spend of `coins` paying `fee`, to one output.
fn spend(coins: &[Coin], fee: u64) -> Transaction {
    let value: u64 = coins.iter().map(|c| c.value).sum();
    tx_v2(
        coins
            .iter()
            .map(|c| tx_in_rbf(c.outpoint.txid, c.outpoint.vout))
            .collect(),
        vec![op_true_out(value - fee)],
    )
}

/// Puts a spend of `coin` paying `fee` in the pool.
fn pooled(ctx: &RpcContext, coin: Coin, fee: u64) -> Transaction {
    let tx = spend(&[coin], fee);
    rpc_ok(ctx, "sendrawtransaction", vec![hex(&tx), json!(0)]);
    tx
}

/// A commitment that cannot replace the pool's conflict on its own goes in
/// with its fee-bumping child, and the child's fee pays for the replacement
/// (Core `PackageRBFChecks`).
#[test]
fn submitpackage_child_pays_for_its_parent_to_replace_a_conflict() {
    let (ctx, _dir, _hub) = mature_ctx();
    let coin = mature_coinbase(&ctx);
    let conflict = pooled(&ctx, coin, 5_000);
    let parent = spend(&[coin], 1_000);
    let child = spend(&[Coin::of(&parent, 0)], 20_000);
    let alone = dispatch(&ctx, "sendrawtransaction", vec![hex(&parent)]).unwrap_err();
    assert_eq!(alone["message"], "insufficient fee", "{alone}");

    let pkg = submit(&ctx, &[&parent, &child]);
    assert_eq!(pkg["package_msg"], "success", "{pkg}");
    assert_eq!(pkg["replaced-transactions"], json!([txid_hex(&conflict)]));
    let mp = &ctx.mempool;
    assert!(mp.contains(&parent.compute_txid()), "{pkg}");
    assert!(mp.contains(&child.compute_txid()), "{pkg}");
    assert!(!mp.contains(&conflict.compute_txid()), "{pkg}");
}

/// Each package-RBF rule Core applies refuses the package and leaves the
/// conflict in the pool.
#[test]
fn submitpackage_package_rbf_refusals_keep_the_conflict() {
    let (ctx, _dir, _hub) = mature_ctx();
    let coins = confirmed_coins(&ctx, 8);
    let refused = |txs: &[&Transaction], conflict: &Transaction, msg: &str| {
        let pkg = submit(&ctx, txs);
        assert_eq!(pkg["package_msg"], msg, "{pkg}");
        assert_eq!(pkg["replaced-transactions"], json!([]), "{pkg}");
        let mp = &ctx.mempool;
        assert!(mp.contains(&conflict.compute_txid()), "{msg}: {pkg}");
        for tx in txs {
            assert!(!mp.contains(&tx.compute_txid()), "{msg}: {pkg}");
        }
    };

    let in_pool = pooled(&ctx, coins[0], 1_000);
    let conflict = pooled(&ctx, coins[1], 5_000);
    let parent = spend(&[coins[1], Coin::of(&in_pool, 0)], 1_000);
    let child = spend(&[Coin::of(&parent, 0)], 20_000);
    refused(
        &[&parent, &child],
        &conflict,
        "package RBF failed: new transaction cannot have mempool ancestors",
    );

    let conflict = pooled(&ctx, coins[2], 5_000);
    let first = spend(&[coins[2]], 1_000);
    let second = spend(&[coins[3]], 0);
    let child = spend(&[Coin::of(&first, 0), Coin::of(&second, 0)], 30_000);
    refused(
        &[&first, &second, &child],
        &conflict,
        "package RBF failed: package must be 1-parent-1-child",
    );

    let conflict = pooled(&ctx, coins[4], 30_000);
    let parent = spend(&[coins[4]], 1_000);
    let child = spend(&[Coin::of(&parent, 0)], 20_000);
    refused(
        &[&parent, &child],
        &conflict,
        "package RBF failed: insufficient anti-DoS fees",
    );

    // The parent's negative delta counts against the package.
    let conflict = pooled(&ctx, coins[7], 10_000);
    let parent = spend(&[coins[7]], 1_000);
    let child = spend(&[Coin::of(&parent, 0)], 20_000);
    rpc_ok(
        &ctx,
        "prioritisetransaction",
        vec![
            json!(parent.compute_txid().to_string()),
            json!(0),
            json!(-20_000),
        ],
    );
    refused(
        &[&parent, &child],
        &conflict,
        "package RBF failed: insufficient anti-DoS fees",
    );

    let conflict = pooled(&ctx, coins[5], 10_000);
    let parent = spend(&[coins[5]], 9_000);
    let child = spend(&[Coin::of(&parent, 0)], 2_000);
    refused(
        &[&parent, &child],
        &conflict,
        "package RBF failed: package feerate is less than or equal to parent feerate",
    );

    // More fee than the conflict in total, at a lower feerate.
    let conflict = pooled(&ctx, coins[6], 10_000);
    let mut parent = spend(&[coins[6]], 1_000);
    let fanned = parent.output[0].value.to_sat() / 60;
    parent.output[0].value -= Amount::from_sat(fanned * 59);
    parent.output.extend((0..59).map(|_| op_true_out(fanned)));
    let child = spend(&[Coin::of(&parent, 0)], 10_000);
    refused(
        &[&parent, &child],
        &conflict,
        "package RBF failed: insufficient feerate: does not improve feerate diagram",
    );
}
