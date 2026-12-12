//! Shared vectors for P2MR (BIP 360), bk keys in tapscript, and
//! OP_CHECKSHRINCS, from the reference branch of Bitcoin Core
//! (`tests/fixtures/README.md` has the commit).
//!
//! Each entry is one input spend, in Core's `script_assets_test.json` shape,
//! plus `requires`: the deployments whose rules the spend exercises. Core
//! checks that an invalid entry fails the same way with only those active,
//! so the entries whose `requires` we implement can run here with the flags
//! of the others dropped. An entry must accept or reject as the file says,
//! and a reject must carry the error mapped from Core's message.

use bitcoin::consensus::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{ScriptBuf, Transaction, TxOut, Witness};
use rbitcoin_consensus::block::{ScriptCheckJob, ScriptVerifyFlags};
use rbitcoin_consensus::error::ConsensusError;
use rbitcoin_consensus::script::interpreter::{
    TRIPPED_SHRINCS, TRIPPED_SIG32, TRIPPED_SIG48, TRIPPED_SIG64,
};
use serde_json::Value;

/// The deployments this tree and its reference branch implement.
const IMPLEMENTED: &[&str] = &["P2MR", "BKCURVES", "CHECKSHRINCS", "TRIPWIRE"];

/// Core `ScriptErrorString` → our script error, for every error an entry
/// this tree runs can expect. A Core error may map to more than one of ours:
/// Core's PUSH_SIZE covers both an oversized witness item and an oversized push.
const ERRORS: &[(&str, &str)] = &[
    ("Invalid Schnorr signature", "tapscript CHECKSIG failed"),
    ("Invalid bk signature hash type", "BK_SIG_HASHTYPE"),
    ("Invalid bk signature size", "BK_SIG_SIZE"),
    ("Invalid bk signature", "BK_SIG"),
    (
        "Invalid Taproot control block size",
        "TAPROOT_WRONG_CONTROL_SIZE",
    ),
    (
        "Script evaluated without error but finished with a false/empty top stack element",
        "script false",
    ),
    (
        "The lowest bit of the first byte of a P2MR control block must be set",
        "P2MR_CONTROL_BIT",
    ),
    ("Stack size limit exceeded", "stack size"),
    (
        "Stack size must be exactly one after execution",
        "cleanstack",
    ),
    ("Push value size limit exceeded", "PUSH_SIZE"),
    ("Push value size limit exceeded", "push too large"),
    ("Stack size limit exceeded", "stack size"),
    (
        "Stack size must be exactly one after execution",
        "cleanstack",
    ),
    ("Witness program hash mismatch", "WITNESS_PROGRAM_MISMATCH"),
    ("Empty public key in tapscript", "tapscript empty pubkey"),
    (
        "Invalid SHRINCS signature hash type",
        "SHRINCS_SIG_HASHTYPE",
    ),
    ("Invalid SHRINCS signature size", "SHRINCS_SIG_SIZE"),
    ("Invalid SHRINCS signature", "SHRINCS_SIG"),
    (
        "Non-empty signature for a 2-byte public key",
        "DEAD_KEY_SIG",
    ),
    ("Stack size limit exceeded", "stack size"),
    (
        "Stack size must be exactly one after execution",
        "cleanstack",
    ),
    (
        "Script failed an OP_CHECKSHRINCSVERIFY operation",
        "CHECKSHRINCSVERIFY",
    ),
    (
        "Too much signature validation relative to witness weight",
        "tapscript validation weight",
    ),
    (
        "Script failed an OP_CHECKSIGVERIFY operation",
        "CHECKSIGVERIFY empty",
    ),
    (
        "Operation not valid with the current stack size",
        "stack empty",
    ),
];

fn hex(s: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(s).expect("fixture hex")
}

fn flags(names: &str) -> ScriptVerifyFlags {
    let mut f = ScriptVerifyFlags::buried(false, false, false, false, false);
    f.null_dummy = false;
    f.witness_active = false;
    for name in names.split(',') {
        match name {
            "P2SH" => f.bip16_active = true,
            "DERSIG" => f.bip66_active = true,
            "CHECKLOCKTIMEVERIFY" => f.bip65_active = true,
            "CHECKSEQUENCEVERIFY" => f.bip112_active = true,
            "WITNESS" => f.witness_active = true,
            "NULLDUMMY" => f.null_dummy = true,
            "TAPROOT" => f.taproot_active = true,
            "P2MR" => f.p2mr_active = true,
            "CHECKSHRINCS" => f.checkshrincs_active = true,
            "BKCURVES" => f.bkcurves_active = true,
            "TRIPWIRE" => f.tripwire_active = true,
            "TRIPPED_SIG32" => f.tripwire_tripped |= TRIPPED_SIG32,
            "TRIPPED_SIG48" => f.tripwire_tripped |= TRIPPED_SIG48,
            "TRIPPED_SHRINCS" => f.tripwire_tripped |= TRIPPED_SHRINCS,
            "TRIPPED_SIG64" => f.tripwire_tripped |= TRIPPED_SIG64,
            n => panic!("unknown flag {n}"),
        }
    }
    f
}

struct Outcome {
    ran: usize,
    rejected: usize,
}

/// Run each entry whose `requires` we implement under the flags
/// `flags_for(entry flags, requires)` gives, skipping it on `None`.
fn run_entries(flags_for: impl Fn(&str, &[&str]) -> Option<ScriptVerifyFlags>) -> Outcome {
    let text = include_str!("../fixtures/pq_script_assets/pq_script_assets.json");
    let entries: Vec<Value> = serde_json::from_str(text).expect("fixture json");
    let mut outcome = Outcome {
        ran: 0,
        rejected: 0,
    };
    for entry in &entries {
        let requires: Vec<&str> = entry["requires"]
            .as_array()
            .expect("requires")
            .iter()
            .map(|r| r.as_str().expect("requires name"))
            .collect();
        if !requires.iter().all(|r| IMPLEMENTED.contains(r)) {
            continue;
        }
        let Some(job_flags) = flags_for(entry["flags"].as_str().expect("flags"), &requires) else {
            continue;
        };
        let comment = entry["comment"].as_str().expect("comment");
        let mut tx: Transaction =
            deserialize(&hex(entry["tx"].as_str().expect("tx"))).expect("fixture tx");
        let prevouts: Vec<TxOut> = entry["prevouts"]
            .as_array()
            .expect("prevouts")
            .iter()
            .map(|p| deserialize(&hex(p.as_str().expect("prevout"))).expect("fixture prevout"))
            .collect();
        let index = entry["index"].as_u64().expect("index") as usize;
        let (spend, expected) = match entry.get("success") {
            Some(spend) => (spend, None),
            None => {
                let core = entry["error"].as_str().expect("error");
                let ours: Vec<&str> = ERRORS
                    .iter()
                    .filter(|(c, _)| core.starts_with(c))
                    .map(|(_, o)| *o)
                    .collect();
                assert!(
                    !ours.is_empty(),
                    "{comment}: no mapping for Core error {core:?}"
                );
                (&entry["failure"], Some(ours))
            }
        };
        tx.input[index].script_sig =
            ScriptBuf::from(hex(spend["scriptSig"].as_str().expect("scriptSig")));
        tx.input[index].witness = Witness::from_slice(
            &spend["witness"]
                .as_array()
                .expect("witness")
                .iter()
                .map(|w| hex(w.as_str().expect("witness item")))
                .collect::<Vec<_>>(),
        );
        let job = ScriptCheckJob::try_new(prevouts, tx, job_flags).expect("job");
        let got = rbitcoin_consensus::script::verify_job_all_inputs(&job);
        match (expected, got) {
            (None, Ok(())) => {}
            (None, Err(e)) => panic!("{comment}: valid spend rejected: {e:?}"),
            (Some(want), Ok(())) => panic!("{comment}: invalid spend accepted, want {want:?}"),
            // The verifier appends ` txid=… vin=…` to the reason.
            (Some(want), Err(ConsensusError::Script(got)))
                if want.contains(&got.split(" txid=").next().unwrap_or_default()) =>
            {
                outcome.rejected += 1;
            }
            (Some(want), Err(e)) => panic!("{comment}: want {want:?}, got {e:?}"),
        }
        outcome.ran += 1;
    }
    outcome
}

/// Every entry whose deployments we implement matches Core, and the filter
/// leaves both valid and invalid spends to run.
#[test]
fn pq_script_assets_match_core() {
    let outcome = run_entries(|names, _| Some(flags(names)));
    assert!(outcome.rejected > 0, "no invalid entry ran");
    assert!(outcome.ran > outcome.rejected, "no valid entry ran");
}

/// The mempool applies the drafts on every network: rbitcoin relays unknown
/// witness versions and OP_SUCCESSx, so enforcing them only tightens what
/// it admits, and on regtest, where blocks enforce them, it must. Each
/// entry with its deployments active gets the same answer there.
#[test]
fn pq_script_assets_unconfirmed_flags_enforce_the_drafts() {
    let outcome = run_entries(|names, requires| {
        let active: Vec<&str> = names.split(',').collect();
        requires.iter().all(|r| active.contains(r)).then(|| {
            // The tripped tripwires are chain state: the mempool takes the tip's.
            let mut f = ScriptVerifyFlags::unconfirmed(0);
            f.tripwire_tripped = flags(names).tripwire_tripped;
            f
        })
    });
    assert!(outcome.rejected > 0, "no invalid entry ran");
}
