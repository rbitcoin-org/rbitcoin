//! bip-p521-schnorr test vectors through the C library.

use rbitcoin_p521::{verify, P521_PUBKEY_LEN, P521_SIG_LEN};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Rows of `index,secret key,public key,aux_rand,message,signature,
/// verification result,comment`; the comment may hold commas.
fn rows() -> Vec<Vec<&'static str>> {
    include_str!("fixtures/test-vectors.csv")
        .lines()
        .skip(1)
        .map(|line| {
            let cols: Vec<&str> = line.splitn(8, ',').collect();
            assert_eq!(cols.len(), 8, "row: {line}");
            cols
        })
        .collect()
}

#[test]
fn p521_schnorr_vectors_verify_as_the_draft_says() {
    let mut valid = 0;
    let rows = rows();
    for cols in &rows {
        let (pubkey, msg, sig) = (hex(cols[2]), hex(cols[4]), hex(cols[5]));
        let expected = match cols[6] {
            "TRUE" => true,
            "FALSE" => false,
            other => panic!("verification result {other}"),
        };
        assert_eq!(
            verify(&sig, &pubkey, &msg),
            expected,
            "{}: {}",
            cols[0],
            cols[7]
        );
        valid += usize::from(expected);
    }
    assert_eq!(rows.len(), 19);
    assert_eq!(valid, 5, "the vectors mix valid and invalid rows");
}

#[test]
fn p521_verify_refuses_other_sizes() {
    let rows = rows();
    let row = &rows[0];
    let (pubkey, msg, sig) = (hex(row[2]), hex(row[4]), hex(row[5]));
    assert_eq!(pubkey.len(), P521_PUBKEY_LEN);
    assert_eq!(sig.len(), P521_SIG_LEN);
    assert!(verify(&sig, &pubkey, &msg));
    let mut long = sig.clone();
    long.push(0);
    assert!(!verify(&long, &pubkey, &msg));
    assert!(!verify(&sig[..P521_SIG_LEN - 1], &pubkey, &msg));
    assert!(!verify(&sig, &pubkey[..P521_PUBKEY_LEN - 1], &msg));
    // libsecp521r1 also parses 67-byte SEC1 compressed and 133-byte
    // uncompressed keys; a P-521 tapscript key is only the 66-byte packed66
    // form. The same point as a SEC1 compressed key: 0x02 or 0x03 for the y
    // parity, then x.
    let mut sec1 = vec![0x02 | (pubkey[0] >> 7)];
    sec1.push(pubkey[0] & 1);
    sec1.extend_from_slice(&pubkey[1..]);
    assert_eq!(sec1.len(), P521_PUBKEY_LEN + 1);
    assert!(!verify(&sig, &sec1, &msg));
}
