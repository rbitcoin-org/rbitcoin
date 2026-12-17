use bitcoin::hex::FromHex;
use rbitcoin_consensus::waystone::Key;
use serde_json::Value;

fn vectors() -> Vec<Value> {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/waystone/vectors.json")).unwrap();
    assert_eq!(rows.len(), 18);
    rows
}

fn bytes(row: &Value, name: &str) -> Vec<u8> {
    Vec::from_hex(row[name].as_str().unwrap()).unwrap()
}

fn valid(key: &[u8], sig: &[u8], msg: &[u8; 32]) -> bool {
    Key::parse(key)
        .and_then(|k| k.signature(sig))
        .is_some_and(|s| s.verify(msg))
}

#[test]
fn waystone_reference_requires_every_component() {
    for row in vectors() {
        let key = bytes(&row, "key");
        let sig = bytes(&row, "sig");
        let msg = bytes(&row, "msg").try_into().unwrap();
        assert!(valid(&key, &sig, &msg), "prefix {}", key[0]);
        let mut offset = 0;
        if key[0] & 4 != 0 {
            // Changing the first signature would also invalidate every later
            // component. Swap only its key to isolate the BIP 340 check.
            let mut other = key.clone();
            other[1..33].copy_from_slice(&bitcoin::secp256k1::constants::GENERATOR_X);
            assert!(!valid(&other, &sig, &msg), "wrong secp256k1 key");
            offset = 64;
        }
        for (bit, size) in [(2, 131), (1, 0)] {
            if key[0] & bit == 0 {
                continue;
            }
            let mut bad = sig.clone();
            bad[offset + 1] ^= 1;
            assert!(!valid(&key, &bad, &msg), "prefix {}, bit {bit}", key[0]);
            offset += size;
        }
    }
}

#[test]
fn waystone_shrincs_binds_the_exact_p521_signature() {
    let rows = vectors();
    let row = rows.iter().find(|r| bytes(r, "key")[0] == 3).unwrap();
    let mut key = bytes(row, "key");
    let mut sig = bytes(row, "sig");
    let msg = bytes(row, "msg").try_into().unwrap();
    let alternate = bytes(row, "alternate");
    sig[..131].copy_from_slice(&alternate);
    assert!(!valid(&key, &sig, &msg));
    // Both P-521 signatures sign this digest. Only one was covered by SHRINCS.
    key[0] = 2;
    assert!(valid(&key[..67], &alternate, &msg));
}

#[test]
fn waystone_rejects_noncanonical_encodings_and_wrong_message() {
    let rows = vectors();
    let row = rows.iter().find(|r| bytes(r, "key")[0] == 2).unwrap();
    let mut key = bytes(row, "key");
    let sig = bytes(row, "sig");
    let msg = bytes(row, "msg").try_into().unwrap();
    assert!(!valid(&key, &sig, &[0; 32]));
    assert!(!valid(&key, &sig[1..], &msg));
    assert!(!valid(&key, &[&sig[..], &[0]].concat(), &msg));
    assert!(!valid(&[&key[..], &[0]].concat(), &sig, &msg));
    let mut unknown = key.clone();
    unknown[0] |= 0x80;
    assert!(!valid(&unknown, &sig, &msg));
    let standalone_k1 = [&[4][..], &bitcoin::secp256k1::constants::GENERATOR_X].concat();
    assert!(Key::parse(&standalone_k1).is_none());
    assert!(Key::parse(&[0]).is_none());
    let mut reserved = sig.clone();
    reserved[0] |= 4;
    assert!(!valid(&key, &reserved, &msg));
    let mut scalar = sig.clone();
    scalar[0] |= 1;
    scalar[66..].fill(255);
    assert!(!valid(&key, &scalar, &msg));
    key[1..].fill(255);
    key[1] = 1; // x = p
    assert!(!valid(&key, &sig, &msg));
}

use bitcoin::{consensus::deserialize, Transaction, Witness};
use rbitcoin_consensus::{
    script::verify_job_all_inputs, ChainParams, ScriptCheckJob, ScriptVerifyFlags,
};

fn active() -> ScriptVerifyFlags {
    let mut params = ChainParams::regtest();
    params
        .apply_test_activation_height("waystone", 123)
        .unwrap();
    ScriptVerifyFlags::for_block(&params, 123, &[0; 32], 0)
}

fn script_check(
    row: &Value,
    witness: &[Vec<u8>],
) -> Result<(), rbitcoin_consensus::ConsensusError> {
    let mut tx: Transaction = deserialize(&bytes(row, "tx")).unwrap();
    tx.input[0].witness = Witness::from_slice(witness);
    let prevout = deserialize(&bytes(row, "prevout")).unwrap();
    verify_job_all_inputs(&ScriptCheckJob::new(vec![prevout], tx, active()))
}

#[test]
fn waystone_spends_match_python_for_all_three_opcodes() {
    for row in vectors() {
        let mut sig = bytes(&row, "sig");
        sig.extend(bytes(&row, "hash_type"));
        let mut witness = vec![sig, bytes(&row, "script"), bytes(&row, "control")];
        let annex = bytes(&row, "annex");
        if !annex.is_empty() {
            witness.push(annex);
        }
        script_check(&row, &witness).unwrap();
        witness[0][12] ^= 1;
        assert!(
            script_check(&row, &witness).is_err(),
            "invalid nonempty signature"
        );
        witness[0][12] ^= 1;
        if witness.len() == 4 {
            witness[3][1] ^= 1;
            assert!(script_check(&row, &witness).is_err(), "annex is signed");
        } else {
            witness[2][0] ^= 1;
            assert!(script_check(&row, &witness).is_err(), "control bit");
        }
    }
}

#[test]
fn waystone_repeated_check_budget_and_mixed_threshold() {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/waystone/script.json")).unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let witness = row["witness"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Vec::from_hex(v.as_str().unwrap()).unwrap())
            .collect::<Vec<_>>();
        let result = script_check(&row, &witness);
        if row["valid"] == true {
            result.unwrap();
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("validation weight"));
        }
    }
}
