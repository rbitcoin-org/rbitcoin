//! bip-bk-schnorr test vectors through the C library.

use rbitcoin_bkcurves::{verify, BK383_PUBKEY_LEN, BK383_SIG_LEN, BK511_SIG_LEN};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn bk_schnorr_vectors_verify_as_the_draft_says() {
    let csv = include_str!("fixtures/test-vectors.csv");
    let mut rows = 0;
    let mut valid = 0;
    for line in csv.lines().skip(1) {
        let cols: Vec<&str> = line.splitn(9, ',').collect();
        assert_eq!(cols.len(), 9, "row: {line}");
        let (pubkey, msg, sig) = (hex(cols[3]), hex(cols[5]), hex(cols[6]));
        let expected = match cols[7] {
            "TRUE" => true,
            "FALSE" => false,
            other => panic!("verification result {other}"),
        };
        assert_eq!(
            verify(&sig, &pubkey, &msg),
            expected,
            "{} {}: {}",
            cols[0],
            cols[1],
            cols[8]
        );
        rows += 1;
        valid += usize::from(expected);
    }
    assert_eq!(rows, 32);
    assert!(
        valid > 0 && valid < rows,
        "the vectors mix valid and invalid rows"
    );
}

#[test]
fn bk_verify_refuses_mismatched_sizes() {
    let csv = include_str!("fixtures/test-vectors.csv");
    let row: Vec<&str> = csv
        .lines()
        .nth(1)
        .expect("first row")
        .splitn(9, ',')
        .collect();
    let (pubkey, msg, sig) = (hex(row[3]), hex(row[5]), hex(row[6]));
    assert_eq!(pubkey.len(), BK383_PUBKEY_LEN);
    assert_eq!(sig.len(), BK383_SIG_LEN);
    assert!(verify(&sig, &pubkey, &msg));
    // A bk383 key with a signature of bk511's length, and one byte short.
    let mut long = sig.clone();
    long.resize(BK511_SIG_LEN, 0);
    assert!(!verify(&long, &pubkey, &msg));
    assert!(!verify(&sig[..BK383_SIG_LEN - 1], &pubkey, &msg));
    assert!(!verify(&sig, &pubkey[..BK383_PUBKEY_LEN - 1], &msg));
    // libbkcurves also parses 97-byte uncompressed and hybrid keys; a bk key
    // is only ever the 48-byte compressed form.
    let mut uncompressed = vec![0x04];
    uncompressed.extend_from_slice(&pubkey);
    uncompressed.resize(97, 0);
    assert!(!verify(&sig, &uncompressed, &msg));
}
