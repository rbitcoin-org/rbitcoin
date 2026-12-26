//! `gettxoutsetinfo` against blocks this test mines.
//!
//! The coin set is rebuilt from `getblock` (creates, scripts, and spends).
//! MuHash3072 below is the test's own copy of Core's algorithm, pinned to
//! Core's published vector, and is not the scanner.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use rbitcoin_primitives::{display_hash_hex, hex_decode, hex_encode, parse_display_hash32};
use rbitcoin_rpc::methods::{
    ERR_INTERNAL, ERR_INVALID_ADDRESS_OR_KEY, ERR_INVALID_PARAMETER, ERR_METHOD_NOT_FOUND, ERR_MISC,
};
use serde_json::{json, Value};

use super::{dispatch, generated_coinbase_value, named};

const MOD_SUB: u64 = 1_103_717;

#[test]
fn txout_code_puts_coinbase_in_the_low_bit() {
    assert_eq!(rbitcoin_rpc::txoutset::txout_code(5, true), (5 << 1) + 1);
    assert_eq!(rbitcoin_rpc::txoutset::txout_code(5, false), 5 << 1);
    assert_eq!(rbitcoin_rpc::txoutset::txout_code(0, true), 1);
}
const LIMBS: usize = 48;

#[derive(Clone)]
struct Num([u64; LIMBS]);

impl Num {
    fn one() -> Self {
        let mut n = [0u64; LIMBS];
        n[0] = 1;
        Self(n)
    }

    fn from_le_bytes(bytes: &[u8; 384]) -> Self {
        let mut n = [0u64; LIMBS];
        for (i, limb) in n.iter_mut().enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            *limb = u64::from_le_bytes(buf);
        }
        canonicalize(&mut n);
        Self(n)
    }

    fn to_le_bytes(&self) -> [u8; 384] {
        let mut out = [0u8; 384];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }
}

fn canonicalize(n: &mut [u64; LIMBS]) {
    if would_add_overflow(n, MOD_SUB) {
        let wrapped = add_u64(n, MOD_SUB);
        assert!(wrapped);
    }
}

fn would_add_overflow(n: &[u64; LIMBS], add: u64) -> bool {
    let mut carry = add as u128;
    for limb in n {
        let sum = *limb as u128 + carry;
        carry = sum >> 64;
        if carry == 0 {
            return false;
        }
    }
    true
}

fn add_u64(n: &mut [u64; LIMBS], add: u64) -> bool {
    let mut carry = add as u128;
    for limb in n.iter_mut() {
        let sum = *limb as u128 + carry;
        *limb = sum as u64;
        carry = sum >> 64;
        if carry == 0 {
            return false;
        }
    }
    true
}

fn add_assign(dst: &mut [u64; LIMBS], src: &[u64; LIMBS]) -> u64 {
    let mut carry = 0u128;
    for i in 0..LIMBS {
        let sum = dst[i] as u128 + src[i] as u128 + carry;
        dst[i] = sum as u64;
        carry = sum >> 64;
    }
    carry as u64
}

fn mul_by_sub(hi: &[u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut out = [0u64; LIMBS];
    let mut carry = 0u128;
    for i in 0..LIMBS {
        let sum = hi[i] as u128 * u128::from(MOD_SUB) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn mul_wide(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; 96] {
    let mut out = [0u64; 96];
    for (i, a_limb) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, b_limb) in b.iter().enumerate() {
            let pos = i + j;
            let sum =
                out[pos] as u128 + u128::from(carry) + u128::from(*a_limb) * u128::from(*b_limb);
            out[pos] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        let pos = i + LIMBS;
        let sum = out[pos] as u128 + u128::from(carry);
        out[pos] = sum as u64;
        assert_eq!(sum >> 64, 0);
    }
    out
}

fn mul_mod(a: &Num, b: &Num) -> Num {
    let wide = mul_wide(&a.0, &b.0);
    let mut lo = [0u64; LIMBS];
    let mut hi = [0u64; LIMBS];
    lo.copy_from_slice(&wide[..LIMBS]);
    hi.copy_from_slice(&wide[LIMBS..]);
    let (prod, prod_hi) = mul_by_sub(&hi);
    let spilled = add_assign(&mut lo, &prod);
    let extra = prod_hi + spilled;
    let add = extra * MOD_SUB;
    if add_u64(&mut lo, add) {
        let wrapped = add_u64(&mut lo, MOD_SUB);
        assert!(!wrapped);
    }
    canonicalize(&mut lo);
    Num(lo)
}

fn p_minus_2() -> Num {
    let mut n = [u64::MAX; LIMBS];
    n[0] = u64::MAX - (MOD_SUB + 1);
    Num(n)
}

fn pow_mod(base: &Num, exp: &Num) -> Num {
    let mut result = Num::one();
    let mut started = false;
    for limb_i in (0..LIMBS).rev() {
        for bit in (0..64).rev() {
            let on = ((exp.0[limb_i] >> bit) & 1) == 1;
            if !started {
                if !on {
                    continue;
                }
                started = true;
                result = base.clone();
                continue;
            }
            result = mul_mod(&result, &result);
            if on {
                result = mul_mod(&result, base);
            }
        }
    }
    result
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    fn rotl(v: u32, bits: u32) -> u32 {
        v.rotate_left(bits)
    }
    fn word(b: &[u8]) -> u32 {
        u32::from_le_bytes(b.try_into().unwrap())
    }
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        init[4 + i] = word(&key[i * 4..i * 4 + 4]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = word(&nonce[i * 4..i * 4 + 4]);
    }
    let mut s = init;
    for _ in 0..10 {
        const IDX: [(usize, usize, usize, usize); 8] = [
            (0, 4, 8, 12),
            (1, 5, 9, 13),
            (2, 6, 10, 14),
            (3, 7, 11, 15),
            (0, 5, 10, 15),
            (1, 6, 11, 12),
            (2, 7, 8, 13),
            (3, 4, 9, 14),
        ];
        for (a, b, c, d) in IDX {
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = rotl(s[d] ^ s[a], 16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = rotl(s[b] ^ s[c], 12);
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = rotl(s[d] ^ s[a], 8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = rotl(s[b] ^ s[c], 7);
        }
    }
    for i in 0..16 {
        s[i] = s[i].wrapping_add(init[i]);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
    }
    out
}

fn to_num3072(sha: &[u8; 32]) -> Num {
    let nonce = [0u8; 12];
    let mut bytes = [0u8; 384];
    for counter in 0..6 {
        let block = chacha20_block(sha, &nonce, counter);
        bytes[counter as usize * 64..counter as usize * 64 + 64].copy_from_slice(&block);
    }
    Num::from_le_bytes(&bytes)
}

struct OracleMuHash {
    num: Num,
    den: Num,
}

impl OracleMuHash {
    fn new() -> Self {
        Self {
            num: Num::one(),
            den: Num::one(),
        }
    }

    fn insert(&mut self, data: &[u8]) {
        let sha = sha256::Hash::hash(data).to_byte_array();
        self.num = mul_mod(&self.num, &to_num3072(&sha));
    }

    /// A set with no removes has denominator 1, whose inverse is 1. The
    /// Core vector test keeps a remove, so `pow_mod` still runs there.
    fn digest(&self) -> [u8; 32] {
        let val = if self.den.0 == Num::one().0 {
            self.num.clone()
        } else {
            mul_mod(&self.num, &pow_mod(&self.den, &p_minus_2()))
        };
        sha256::Hash::hash(&val.to_le_bytes()).to_byte_array()
    }
}

fn write_compact(out: &mut Vec<u8>, n: u64) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

struct OracleCoin {
    txid: [u8; 32],
    vout: u32,
    height: u32,
    coinbase: bool,
    value: u64,
    script: Vec<u8>,
}

fn serialize_coin(c: &OracleCoin) -> Vec<u8> {
    let mut out = Vec::with_capacity(50 + c.script.len());
    out.extend_from_slice(&c.txid);
    out.extend_from_slice(&c.vout.to_le_bytes());
    let code = (c.height << 1) | u32::from(c.coinbase);
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&c.value.to_le_bytes());
    write_compact(&mut out, c.script.len() as u64);
    out.extend_from_slice(&c.script);
    out
}

fn bogo_size(script_len: usize) -> u64 {
    50 + script_len as u64
}

fn muhash_of(coins: &[OracleCoin]) -> [u8; 32] {
    let mut h = OracleMuHash::new();
    for c in coins {
        h.insert(&serialize_coin(c));
    }
    h.digest()
}

fn unspendable(script: &[u8]) -> bool {
    script.first() == Some(&0x6a) || script.len() > 10_000
}

fn block_at(ctx: &rbitcoin_rpc::methods::RpcContext, height: u32) -> Value {
    let hash = dispatch(ctx, "getblockhash", vec![json!(height)]).unwrap();
    dispatch(ctx, "getblock", vec![hash, json!(2)]).unwrap()
}

fn btc_sats(v: &Value) -> u64 {
    let text = v.to_string();
    let (whole, frac) = text.split_once('.').unwrap_or((text.as_str(), ""));
    let mut frac = frac.to_string();
    while frac.len() < 8 {
        frac.push('0');
    }
    assert_eq!(frac.len(), 8, "{text}");
    whole.parse::<u64>().unwrap() * 100_000_000 + frac[..8].parse::<u64>().unwrap()
}

/// Coins `getblock` says are in the set at `asof`, ignoring the scanner.
fn coins_from_blocks(ctx: &rbitcoin_rpc::methods::RpcContext, asof: u32) -> Vec<OracleCoin> {
    let mut spent = std::collections::BTreeSet::<([u8; 32], u32)>::new();
    let mut created = Vec::new();
    for height in 1..=asof {
        let blk = block_at(ctx, height);
        for tx in blk["tx"].as_array().unwrap() {
            let txid = parse_display_hash32(tx["txid"].as_str().unwrap()).unwrap();
            let coinbase = tx["vin"][0].get("coinbase").is_some();
            if !coinbase {
                for vin in tx["vin"].as_array().unwrap() {
                    let prev = parse_display_hash32(vin["txid"].as_str().unwrap()).unwrap();
                    let vout = vin["vout"].as_u64().unwrap() as u32;
                    spent.insert((prev, vout));
                }
            }
            for (n, vout) in tx["vout"].as_array().unwrap().iter().enumerate() {
                let script = hex_decode(vout["scriptPubKey"]["hex"].as_str().unwrap()).unwrap();
                created.push(OracleCoin {
                    txid,
                    vout: n as u32,
                    height,
                    coinbase,
                    value: btc_sats(&vout["value"]),
                    script,
                });
            }
        }
    }
    created
        .into_iter()
        .filter(|c| !unspendable(&c.script) && !spent.contains(&(c.txid, c.vout)))
        .collect()
}

struct Expect {
    txouts: u64,
    total: u64,
    bogosize: u64,
    transactions: u64,
    muhash: String,
}

fn expect_at(ctx: &rbitcoin_rpc::methods::RpcContext, asof: u32) -> Expect {
    let coins = coins_from_blocks(ctx, asof);
    let mut txs = std::collections::BTreeSet::<[u8; 32]>::new();
    let mut total = 0u64;
    let mut bogosize = 0u64;
    for c in &coins {
        txs.insert(c.txid);
        total += c.value;
        bogosize += bogo_size(c.script.len());
    }
    Expect {
        txouts: coins.len() as u64,
        total,
        bogosize,
        transactions: txs.len() as u64,
        muhash: display_hash_hex(muhash_of(&coins)),
    }
}

fn assert_stats(got: &Value, exp: &Expect, best: &str, height: u32) {
    assert!(got.get("disk_size").is_none(), "{got}");
    assert!(got.get("hash_serialized_3").is_none(), "{got}");
    assert_eq!(got["height"].as_u64().unwrap(), u64::from(height), "{got}");
    assert_eq!(got["bestblock"].as_str().unwrap(), best, "{got}");
    assert_eq!(got["txouts"].as_u64().unwrap(), exp.txouts, "{got}");
    assert_eq!(got["bogosize"].as_u64().unwrap(), exp.bogosize, "{got}");
    assert_eq!(
        got["transactions"].as_u64().unwrap(),
        exp.transactions,
        "{got}"
    );
    assert_eq!(btc_sats(&got["total_amount"]), exp.total, "{got}");
}

#[test]
fn muhash3072_oracle_matches_core_vector() {
    let block = chacha20_block(&[0u8; 32], &[0u8; 12], 0);
    assert_eq!(
        hex_encode(&block[..32]),
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
    );
    let mut h = OracleMuHash::new();
    h.insert(&[0u8; 32]);
    h.insert(&{
        let mut v = [0u8; 32];
        v[0] = 1;
        v
    });
    let mut removed = [0u8; 32];
    removed[0] = 2;
    // Core's remove multiplies the denominator. This vector is insert/insert/remove.
    let sha = sha256::Hash::hash(&removed).to_byte_array();
    h.den = mul_mod(&h.den, &to_num3072(&sha));
    let digest = h.digest();
    assert_eq!(
        display_hash_hex(digest),
        "10d312b100cbd32ada024a6646e40d3482fcff103668d2625f10002a607d5863"
    );
    let mut prod = rbitcoin_rpc::txoutset::MuHash3072::new();
    prod.insert(&[0u8; 32]);
    let mut one = [0u8; 32];
    one[0] = 1;
    prod.insert(&one);
    // Production only inserts: the same product before the oracle's remove.
    h.den = Num::one();
    assert_eq!(prod.digest(), h.digest());

    // (P-1)^2 ≡ 1 (mod P), so the reducer is not only the published vector.
    let mut pm1 = [u64::MAX; LIMBS];
    pm1[0] = u64::MAX - MOD_SUB;
    let pm1 = Num(pm1);
    let squared = mul_mod(&pm1, &pm1);
    assert_eq!(squared.0[0], 1);
    assert!(squared.0[1..].iter().all(|l| *l == 0));
}

#[test]
fn output_membership_matches_the_coins_view() {
    use rbitcoin_rpc::txoutset::output_in_txout_set;
    let spendable = [0x51u8];
    let op_return = [0x6au8, 0x01, 0xaa];
    assert!(!output_in_txout_set(0, &spendable, 0, None, false));
    assert!(output_in_txout_set(1, &spendable, 1, None, false));
    assert!(!output_in_txout_set(1, &op_return, 1, None, false));
    assert!(!output_in_txout_set(1, &spendable, 5, Some(5), false));
    assert!(output_in_txout_set(1, &spendable, 4, Some(5), false));
    assert!(!output_in_txout_set(91_812, &spendable, 91_842, None, true));
    assert!(output_in_txout_set(91_812, &spendable, 91_841, None, false));
    let huge = vec![0x51u8; 10_001];
    assert!(!output_in_txout_set(2, &huge, 2, None, false));
}

#[test]
fn gettxoutsetinfo_reports_tip_and_hash_or_height() {
    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    dispatch(&ctx, "generate", vec![json!(101)]).unwrap();
    let before = 101u32;
    let before_hash = dispatch(&ctx, "getblockhash", vec![json!(before)]).unwrap();
    let before_hash = before_hash.as_str().unwrap().to_string();

    let cb = generated_coinbase_value(&ctx, 1);
    let keep = cb - 50_000;
    let blk = block_at(&ctx, 1);
    let cb_txid = blk["tx"][0]["txid"].as_str().unwrap();
    let spend = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![rbitcoin_consensus::testutil::tx_in_max(
            bitcoin::Txid::from_byte_array(parse_display_hash32(cb_txid).unwrap()),
            0,
        )],
        output: vec![
            rbitcoin_consensus::testutil::op_true_out(keep),
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([0xde, 0xad, 0xbe, 0xef]),
            },
        ],
    };
    let hex = hex_encode(serialize(&spend));
    dispatch(&ctx, "sendrawtransaction", vec![json!(hex)]).unwrap();
    dispatch(&ctx, "generate", vec![json!(1)]).unwrap();
    let tip = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    let tip_hash = dispatch(&ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(tip > before);

    let tip_exp = expect_at(&ctx, tip);
    let earlier = expect_at(&ctx, before);
    assert_ne!(tip_exp.txouts, earlier.txouts);
    assert_ne!(tip_exp.muhash, earlier.muhash);

    assert_muhash_queries(
        &ctx,
        tip,
        &tip_hash,
        &tip_exp,
        before,
        &before_hash,
        &earlier,
    );

    // The spent coinbase is gone at the tip and still present at the earlier block.
    let spent = dispatch(
        &ctx,
        "gettxout",
        vec![json!(cb_txid), json!(0), json!(false)],
    )
    .unwrap();
    assert!(spent.is_null(), "{spent}");

    assert_rejected_queries(&ctx, before, tip);

    dispatch(&ctx, "generate", vec![json!(1)]).unwrap();
    let side = dispatch(&ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    dispatch(&ctx, "invalidateblock", vec![json!(side)]).unwrap();
    let stale = dispatch(
        &ctx,
        "gettxoutsetinfo",
        named(json!({"hash_or_height": side})),
    )
    .unwrap_err();
    assert_eq!(stale["code"], ERR_INTERNAL, "{stale}");
    assert_eq!(stale["message"], "Unable to read UTXO set", "{stale}");
}

/// Dense creates cross the membership output budget without losing rows.
#[test]
fn gettxoutsetinfo_splits_a_dense_membership_batch() {
    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    dispatch(&ctx, "generate", vec![json!(103)]).unwrap();
    const N: u32 = 6_000;
    for height in 1..=3 {
        let blk = block_at(&ctx, height);
        let cb_txid = bitcoin::Txid::from_byte_array(
            parse_display_hash32(blk["tx"][0]["txid"].as_str().unwrap()).unwrap(),
        );
        let value = generated_coinbase_value(&ctx, height);
        let tx = one_in_tx(
            cb_txid,
            0,
            split_outputs(
                value,
                N,
                500_000,
                rbitcoin_consensus::testutil::op_true_script(),
            ),
        );
        submit_tx(&ctx, &tx);
    }
    drain_mempool(&ctx);
    let got = dispatch(&ctx, "gettxoutsetinfo", named(json!({"hash_type": "none"}))).unwrap();
    assert!(got["txouts"].as_u64().unwrap() >= u64::from(N) * 3, "{got}");
}

/// A read may return less than it was asked for. The scan reads on, on the
/// plain path and behind a session. The fault is process-wide, so each case
/// runs this test alone in a child.
#[cfg(debug_assertions)]
#[test]
fn gettxoutsetinfo_reads_on_after_a_short_read() {
    const CHILD: &str = "RBITCOIN_TEST_SHORT_READS";
    if std::env::var_os(CHILD).is_none() {
        for io in ["pread", "pool"] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["gettxoutsetinfo_reads_on_after_a_short_read", "--nocapture"])
                .env(CHILD, "1")
                .env("RBITCOIN_IO", io)
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{io}: {log}");
        }
        return;
    }
    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    dispatch(&ctx, "generate", vec![json!(5)]).unwrap();
    let scan = || {
        dispatch(
            &ctx,
            "gettxoutsetinfo",
            named(json!({"hash_type": "muhash"})),
        )
    };
    let whole = scan().unwrap();
    rbitcoin_store::io_handle::arm_short_preads_in_process();
    assert_eq!(scan().unwrap()["muhash"], whole["muhash"]);
}

/// A disconnected HTTP request sets the cancel flag; the blocking scan must
/// stop and let its store permit go.
#[test]
fn gettxoutsetinfo_stops_when_the_request_is_cancelled() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    dispatch(&ctx, "generate", vec![json!(1)]).unwrap();
    rbitcoin_rpc::methods::set_scan_cancel(Some(Arc::new(AtomicBool::new(true))));
    let err = dispatch(&ctx, "gettxoutsetinfo", vec![]).unwrap_err();
    rbitcoin_rpc::methods::set_scan_cancel(None);
    assert!(
        err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("cancelled"),
        "{err}"
    );
}

/// A cancel after the first MuHash batch must wait for that batch on drop.
#[cfg(debug_assertions)]
#[test]
fn gettxoutsetinfo_waits_for_a_held_muhash_batch() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            rbitcoin_rpc::txoutset::hold_hash_worker_for_test(false);
        }
    }

    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    dispatch(&ctx, "generate", vec![json!(101)]).unwrap();
    let blk = block_at(&ctx, 1);
    let cb_txid = bitcoin::Txid::from_byte_array(
        parse_display_hash32(blk["tx"][0]["txid"].as_str().unwrap()).unwrap(),
    );
    let value = generated_coinbase_value(&ctx, 1);
    const N: u32 = 300;
    let fee = 1_000u64;
    let each = (value - fee) / u64::from(N);
    let mut outputs = Vec::with_capacity(N as usize);
    for i in 0..N {
        let v = if i + 1 == N {
            value - fee - each * u64::from(N - 1)
        } else {
            each
        };
        outputs.push(rbitcoin_consensus::testutil::op_true_out(v));
    }
    let wide = one_in_tx(cb_txid, 0, outputs);
    submit_tx(&ctx, &wide);
    drain_mempool(&ctx);
    // Leave a create after the wide tx so the next visit observes the cancel.
    dispatch(&ctx, "generate", vec![json!(1)]).unwrap();

    rbitcoin_rpc::txoutset::hold_hash_worker_for_test(true);
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let hook_cancel = Arc::clone(&cancel);
    std::thread::scope(|scope| {
        let _release = Release;
        let scan = scope.spawn(|| {
            rbitcoin_rpc::txoutset::set_after_hash_batch_for_test(Some(Box::new(move || {
                hook_cancel.store(true, Ordering::Relaxed);
            })));
            rbitcoin_rpc::methods::set_scan_cancel(Some(Arc::clone(&cancel)));
            let out = dispatch(&ctx, "gettxoutsetinfo", vec![]);
            rbitcoin_rpc::methods::set_scan_cancel(None);
            rbitcoin_rpc::txoutset::set_after_hash_batch_for_test(None);
            done.store(true, Ordering::Release);
            out
        });
        let start = Instant::now();
        while !rbitcoin_rpc::txoutset::hash_worker_is_ready() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "MuHash worker never reached the held send"
            );
            std::thread::yield_now();
        }
        assert!(
            !done.load(Ordering::Acquire),
            "scan returned before the held worker"
        );
        rbitcoin_rpc::txoutset::hold_hash_worker_for_test(false);
        let err = scan.join().expect("scan thread").unwrap_err();
        assert!(
            err["message"]
                .as_str()
                .unwrap_or_default()
                .contains("cancelled"),
            "{err}"
        );
        assert!(
            done.load(Ordering::Acquire),
            "scan did not finish after the worker was released"
        );
    });
}

/// A spend after a checkpoint over a folded page is still applied.
#[test]
fn gettxoutsetinfo_counts_a_spend_after_a_checkpoint() {
    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    let (wide, _fold_tip, _fold_hash) = folded_wide_spend(&ctx);
    let wide_id = wide.compute_txid();

    let later: Vec<(bitcoin::Txid, u32)> = (820..828).map(|v| (wide_id, v)).collect();
    let spend = spend_inputs(
        &later,
        vec![rbitcoin_consensus::testutil::op_true_out(
            wide.output[820].value.to_sat() * 8 - 100_000,
        )],
    );
    submit_tx(&ctx, &spend);
    drain_mempool(&ctx);

    let tip = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    let best = dispatch(&ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let got = dispatch(&ctx, "gettxoutsetinfo", vec![]).unwrap();
    let exp = expect_at(&ctx, tip);
    assert_stats(&got, &exp, &best, tip);
    assert_eq!(got["muhash"].as_str().unwrap(), exp.muhash);
}

/// A folded spend whose block leaves the best chain must stop removing the
/// coin. The annotation stays; only the strong/fence filter can hide it.
#[test]
fn gettxoutsetinfo_ignores_a_disconnected_spend_annotation() {
    let (ctx, _dir, _hub) = super::ctx_regtest_hub();
    let (_wide, spent_tip, spent_hash) = folded_wide_spend(&ctx);
    let spent = dispatch(&ctx, "gettxoutsetinfo", vec![]).unwrap();
    let spent_exp = expect_at(&ctx, spent_tip);
    assert_stats(&spent, &spent_exp, &spent_hash, spent_tip);

    dispatch(&ctx, "invalidateblock", vec![json!(spent_hash)]).unwrap();
    let tip = dispatch(&ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    let best = dispatch(&ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let got = dispatch(&ctx, "gettxoutsetinfo", vec![]).unwrap();
    let exp = expect_at(&ctx, tip);
    assert_stats(&got, &exp, &best, tip);
    assert_eq!(got["muhash"].as_str().unwrap(), exp.muhash);
}

fn split_outputs(value: u64, n: u32, fee: u64, script: ScriptBuf) -> Vec<TxOut> {
    let each = (value - fee) / u64::from(n);
    (0..n)
        .map(|i| {
            let v = if i + 1 == n {
                value - fee - each * u64::from(n - 1)
            } else {
                each
            };
            rbitcoin_consensus::testutil::tx_out(v, script.clone())
        })
        .collect()
}

fn one_in_tx(txid: bitcoin::Txid, vout: u32, output: Vec<TxOut>) -> Transaction {
    rbitcoin_consensus::testutil::tx_v2(
        vec![rbitcoin_consensus::testutil::tx_in_max(txid, vout)],
        output,
    )
}

fn spend_inputs(inputs: &[(bitcoin::Txid, u32)], output: Vec<TxOut>) -> Transaction {
    rbitcoin_consensus::testutil::tx_v2(
        inputs
            .iter()
            .map(|(txid, vout)| rbitcoin_consensus::testutil::tx_in_max(*txid, *vout))
            .collect(),
        output,
    )
}

fn submit_tx(ctx: &rbitcoin_rpc::methods::RpcContext, tx: &Transaction) {
    let err = dispatch(
        ctx,
        "sendrawtransaction",
        vec![json!(hex_encode(serialize(tx)))],
    );
    if let Err(e) = err {
        panic!("submit {} failed: {e}", tx.compute_txid());
    }
}

fn drain_mempool(ctx: &rbitcoin_rpc::methods::RpcContext) {
    for _ in 0..80 {
        let left = dispatch(ctx, "getrawmempool", vec![]).unwrap();
        if left.as_array().unwrap().is_empty() {
            return;
        }
        dispatch(ctx, "generate", vec![json!(1)]).unwrap();
    }
    panic!("mempool did not drain");
}

/// Create a 1024-output create, spend 300 outputs from page 1, checkpoint
/// so that page becomes a `spent.body` base, and return the wide tx.
fn folded_wide_spend(ctx: &rbitcoin_rpc::methods::RpcContext) -> (Transaction, u32, String) {
    dispatch(ctx, "generate", vec![json!(101)]).unwrap();
    let blk = block_at(ctx, 1);
    let cb_txid = bitcoin::Txid::from_byte_array(
        parse_display_hash32(blk["tx"][0]["txid"].as_str().unwrap()).unwrap(),
    );
    let value = generated_coinbase_value(ctx, 1);
    const N: u32 = 1024;
    const FEE: u64 = 100_000;
    let wide = one_in_tx(
        cb_txid,
        0,
        split_outputs(
            value,
            N,
            FEE,
            rbitcoin_consensus::testutil::op_true_script(),
        ),
    );
    submit_tx(ctx, &wide);
    drain_mempool(ctx);
    let wide_id = wide.compute_txid();

    let first: Vec<(bitcoin::Txid, u32)> = (512..812).map(|v| (wide_id, v)).collect();
    let send = spend_inputs(
        &first,
        vec![rbitcoin_consensus::testutil::op_true_out(
            wide.output[512].value.to_sat() * 300 - FEE,
        )],
    );
    submit_tx(ctx, &send);
    drain_mempool(ctx);
    let tip = dispatch(ctx, "getblockcount", vec![])
        .unwrap()
        .as_u64()
        .unwrap() as u32;
    let hash = dispatch(ctx, "getbestblockhash", vec![])
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    ctx.query.store().checkpoint_spend_through(tip).unwrap();
    assert!(
        ctx.query.store().txs.spent.body_published_len() > 4096,
        "page 1 was not folded"
    );
    (wide, tip, hash)
}

fn assert_muhash_queries(
    ctx: &rbitcoin_rpc::methods::RpcContext,
    tip: u32,
    tip_hash: &str,
    tip_exp: &Expect,
    before: u32,
    before_hash: &str,
    earlier: &Expect,
) {
    let tip_info = dispatch(ctx, "gettxoutsetinfo", vec![]).unwrap();
    assert_stats(&tip_info, tip_exp, tip_hash, tip);
    assert_eq!(tip_info["muhash"].as_str().unwrap(), tip_exp.muhash);

    let omitted = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_type": "muhash"})),
    )
    .unwrap();
    assert_eq!(omitted, tip_info);

    let rejected = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_type": "hash_serialized_3"})),
    )
    .unwrap_err();
    assert_eq!(rejected["code"], ERR_INVALID_PARAMETER, "{rejected}");
    assert!(
        rejected["message"]
            .as_str()
            .unwrap()
            .contains("not a valid hash_type"),
        "{rejected}"
    );

    let by_height = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_type": "muhash", "hash_or_height": before})),
    )
    .unwrap();
    assert_stats(&by_height, earlier, before_hash, before);
    assert_eq!(by_height["muhash"].as_str().unwrap(), earlier.muhash);

    let positional_height = dispatch(
        ctx,
        "gettxoutsetinfo",
        vec![json!("muhash"), json!(before), json!(false)],
    )
    .unwrap();
    assert_eq!(positional_height, by_height);

    let by_hash = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_type": "muhash", "hash_or_height": before_hash})),
    )
    .unwrap();
    assert_stats(&by_hash, earlier, before_hash, before);
    assert_eq!(by_hash["muhash"].as_str().unwrap(), earlier.muhash);

    let positional_hash = dispatch(
        ctx,
        "gettxoutsetinfo",
        vec![json!("muhash"), json!(before_hash)],
    )
    .unwrap();
    assert_eq!(positional_hash, by_hash);

    let none = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_type": "none", "hash_or_height": before})),
    )
    .unwrap();
    assert_stats(&none, earlier, before_hash, before);
    assert!(none.get("muhash").is_none(), "{none}");

    let genesis = dispatch(ctx, "gettxoutsetinfo", named(json!({"hash_or_height": 0}))).unwrap();
    assert!(genesis.get("muhash").is_some(), "{genesis}");
    assert_eq!(genesis["txouts"].as_u64().unwrap(), 0, "{genesis}");
    assert_eq!(genesis["transactions"].as_u64().unwrap(), 0, "{genesis}");
    assert_eq!(btc_sats(&genesis["total_amount"]), 0, "{genesis}");
    assert!(genesis.get("hash_serialized_3").is_none(), "{genesis}");
    assert!(genesis.get("disk_size").is_none(), "{genesis}");
}

fn assert_rejected_queries(ctx: &rbitcoin_rpc::methods::RpcContext, before: u32, tip: u32) {
    let bad_type = dispatch(ctx, "gettxoutsetinfo", vec![json!("foo hash")]).unwrap_err();
    assert_eq!(bad_type["code"], ERR_INVALID_PARAMETER);
    assert!(
        bad_type["message"]
            .as_str()
            .unwrap()
            .contains("not a valid hash_type"),
        "{bad_type}"
    );

    let string_height = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_or_height": before.to_string()})),
    )
    .unwrap_err();
    assert_eq!(
        string_height["code"], ERR_INVALID_PARAMETER,
        "{string_height}"
    );
    let digits = before.to_string();
    assert_eq!(
        string_height["message"],
        format!(
            "hash_or_height must be of length 64 (not {}, for '{digits}')",
            digits.len()
        ),
        "{string_height}"
    );

    let missing = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({
            "hash_or_height": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        })),
    )
    .unwrap_err();
    assert_eq!(missing["code"], ERR_INVALID_ADDRESS_OR_KEY, "{missing}");
    assert!(
        !missing["message"]
            .as_str()
            .unwrap_or("")
            .contains("coinstatsindex"),
        "{missing}"
    );

    let above = dispatch(
        ctx,
        "gettxoutsetinfo",
        named(json!({"hash_or_height": tip + 1})),
    )
    .unwrap_err();
    assert_eq!(above["code"], ERR_INVALID_PARAMETER, "{above}");
    assert!(
        above["message"]
            .as_str()
            .unwrap()
            .contains("after current tip"),
        "{above}"
    );

    let neg = dispatch(ctx, "gettxoutsetinfo", named(json!({"hash_or_height": -1}))).unwrap_err();
    assert_eq!(neg["code"], ERR_INVALID_PARAMETER, "{neg}");

    let vendor = dispatch(ctx, "gettxoutsetinfo", named(json!({"asof": before}))).unwrap_err();
    assert_eq!(vendor["code"], ERR_INVALID_PARAMETER, "{vendor}");
    assert!(
        vendor["message"]
            .as_str()
            .unwrap()
            .contains("Unknown named parameter asof"),
        "{vendor}"
    );

    let help = dispatch(ctx, "help", vec![json!("gettxoutsetinfo")]).unwrap();
    let help = help.as_str().unwrap();
    assert!(help.contains("hash_or_height"), "{help}");
    assert!(help.contains("expensive"), "{help}");
    assert!(!help.contains("asof"), "{help}");
    let listed = dispatch(ctx, "help", vec![]).unwrap();
    assert!(listed
        .as_str()
        .unwrap()
        .lines()
        .any(|l| l == "gettxoutsetinfo"));
    let absent = dispatch(ctx, "scantxoutset", vec![]).unwrap_err();
    assert_eq!(absent["code"], ERR_METHOD_NOT_FOUND);

    let extra = dispatch(
        ctx,
        "gettxoutsetinfo",
        vec![json!("none"), Value::Null, Value::Null, json!(before)],
    )
    .unwrap_err();
    assert_eq!(extra["code"], ERR_MISC, "{extra}");
}
